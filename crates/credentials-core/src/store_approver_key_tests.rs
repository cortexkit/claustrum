use std::collections::BTreeSet;

use cingulate_grant::{Decision, Holder, Resource, ResourceKind, Subject, SubjectKind};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use serde_json::{json, Value};

use super::*;
use crate::{
    agent_secret::{ApprovalEnvelope, LocalUse, SecretScope, SecretUse},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    store::fleet_records::{DesktopKeyChange, DeviceSnapshot, LocalDeviceObservation},
    test_support::{
        approver_texts::{self as texts, ApproverText, AGENT, FLEET, MACHINE, NOW},
        fleet_records::bot_row,
        TestTempDir,
    },
};

#[path = "store_approver_lift_tests.rs"]
mod lift;
#[path = "store_approver_tap_key_tests.rs"]
mod tap_key;

const SCALAR: [u8; 32] = [0x21; 32];
const OTHER_MACHINE: &str = "0000000000000000000000000000000b";

#[test]
fn recovery_transfer_signing_rechecks_the_frozen_generation_on_the_writer() {
    use crate::recovery_transfer::Statement;

    let rig = Rig::new("transfer-signing-generation");
    let text = texts::recovery_transfer(&rig.fingerprint, "Vault receiver");
    rig.refuses(
        &text,
        "a transfer must not sign through the ordinary text reader",
    );
    let transfer = TransferText::read(
        text.input.clone(),
        Statement::decode(text.statements[0].clone()).unwrap(),
    )
    .unwrap();
    assert!(rig
        .store
        .sign_transfer_text_while_live(MACHINE, &transfer, 0, || true)
        .is_err());

    let generation = rig.store.recovery_transfer_generation().unwrap();
    let sign = |generation| {
        rig.store
            .sign_transfer_text_while_live(MACHINE, &transfer, generation, || true)
            .unwrap()
    };
    assert!(sign(generation).unwrap().is_some());
    for member in [texts::OTHER_MEMBER, texts::MEMBER] {
        rig.store
            .set_federation_self_member_audited(
                member,
                crate::audit::AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
    }
    assert!(
        sign(generation).is_err(),
        "change and return bypassed the generation check"
    );
    assert_eq!(
        rig.audit()
            .into_iter()
            .filter(|(op, _)| op == "approver_key_sign")
            .collect::<Vec<_>>(),
        vec![("approver_key_sign".into(), Some(fingerprint(&text.input)))]
    );
}

struct Rig {
    _root: TestTempDir,
    path: std::path::PathBuf,
    store: EncryptedStore,
    fingerprint: String,
    public_key: Vec<u8>,
}

fn descriptor(path: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    }
}

fn master() -> MasterKey {
    MasterKey::from_bytes([61; 32])
}

impl Rig {
    /// A vault that has made its key and has it registered.
    fn new(name: &str) -> Self {
        Self::with_scalar(name, &SCALAR)
    }

    fn with_scalar(name: &str, scalar: &[u8; 32]) -> Self {
        let root = TestTempDir::new(name);
        let path = root.canonicalize().unwrap().join("store.db");
        let sqlite = crate::test_support::open_ready_sqlite(&descriptor(&path)).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master()).unwrap();
        let store = EncryptedStore::open(sqlite, master()).unwrap();
        store
            .set_federation_self_member_audited(
                texts::MEMBER,
                crate::audit::AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let held = store
            .keep_approver_key(MACHINE, NewApproverKey::from_scalar_for_test(scalar))
            .unwrap();
        assert!(!held.registered);
        list(&store, &held.public_key);
        Self {
            _root: root,
            path,
            store,
            fingerprint: held.fingerprint,
            public_key: held.public_key,
        }
    }

    fn read(&self, text: &ApproverText) -> Result<SignableText, TextNotSignable> {
        self.read_at(text, NOW as u64)
    }

    fn read_at(&self, text: &ApproverText, now: u64) -> Result<SignableText, TextNotSignable> {
        self.read_named(text, now, &|_| None)
    }

    fn read_named(
        &self,
        text: &ApproverText,
        now: u64,
        fonso_name: &dyn Fn(&str) -> Option<String>,
    ) -> Result<SignableText, TextNotSignable> {
        self.store
            .read_approver_text(
                &Reader {
                    machine: MACHINE,
                    fingerprint: &self.fingerprint,
                    now_ms: now,
                    local_time: &texts::local_time,
                    fonso_name,
                },
                text,
            )
            .unwrap()
    }

    fn question(&self, text: &ApproverText) -> String {
        self.read(text).unwrap().question().to_owned()
    }

    fn refuses(&self, text: &ApproverText, why: &str) {
        assert!(self.read(text).is_err(), "{why}");
    }

    fn refuses_part(&self, text: &ApproverText, part: Option<FaultyPart>, why: &str) {
        let refused = self.read(text).err();
        assert_eq!(refused, Some(TextNotSignable { part }), "{why}");
    }

    fn audit(&self) -> Vec<(String, Option<String>)> {
        self.store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|row| row.op.starts_with("approver_key"))
            .map(|row| {
                assert_eq!(row.actor, "operator_app:alfonso-desktop");
                assert!(row.credential_id.is_none());
                (row.op, row.payload_hash)
            })
            .collect()
    }
}

/// Register `public_key` as this computer's key the way a proven registration does.
fn list(store: &EncryptedStore, public_key: &[u8]) {
    let snapshot = DeviceSnapshot {
        devices: Vec::new(),
        self_app: Some(LocalDeviceObservation {
            approval_key_fingerprint: fingerprint(public_key),
            fleet_since_ms: 10,
        }),
        removed_from_account: false,
        left_out: Default::default(),
    };
    assert!(store
        .with_fleet_record_transaction(|tx| tx.change_desktop_key(
            DesktopKeyChange::Register(public_key),
            &snapshot,
            || 10,
        ))
        .unwrap());
}

// ---- the texts -----------------------------------------------------------------------

#[test]
fn approver_text_questions_for_every_kind() {
    let rig = Rig::new("approver-questions");
    let asked: Vec<_> = texts::every_kind(&rig.fingerprint)
        .into_iter()
        .map(|(name, text)| (name, rig.question(&text)))
        .collect();
    assert_eq!(
        asked,
        [
            (
                "permission-bot",
                "Allow Fonso agent_4444444444444444 to use the bot github_app:20418 in example-org/demo until you remove it. Allowed: Change, Read, Send",
            ),
            (
                "permission-keep",
                "Let Fonso agent_4444444444444444 keep using the bot github_app:20418 in example-org/demo until you remove it. Allowed: Change, Read, Send",
            ),
            (
                "permission-secret-until",
                "Allow Fonso agent_4444444444444444 to use the secret hetzner for api.hetzner.cloud until 14 Dec 2023, 23:13.",
            ),
            (
                "permission-automation-secret",
                "Allow the automation daily-report (version 7) to use the secret hetzner for api.hetzner.cloud until you remove it.",
            ),
            (
                "permission-bundle",
                "Allow Fonso agent_4444444444444444 to use the bot github_app:20418 in example-org/repo-01 until you remove it, and 38 more. 39 permissions, listed in Alfonso.",
            ),
            (
                "secret-once",
                "Allow Fonso agent_4444444444444444 to use the secret hetzner for api.hetzner.cloud once.",
            ),
            (
                "secret-hour",
                "Allow Fonso agent_4444444444444444 to use the secret hetzner for api.hetzner.cloud for an hour.",
            ),
            (
                "secret-several-hosts",
                "Allow Fonso agent_4444444444444444 to use the secret hetzner for api.hetzner.cloud, dns.hetzner.com until you remove it.",
            ),
            (
                "local-sudo",
                "Allow Fonso agent_4444444444444444 to run apt upgrade with sudo as root once.",
            ),
            (
                "local-ssh",
                "Allow Fonso agent_4444444444444444 to sign in to deploy@server.example.org port 22 with the SSH key signing:deploy once.",
            ),
            (
                "automation-secret",
                "Allow the automation daily-report (version 7) to use the secret hetzner for api.hetzner.cloud.",
            ),
            (
                "automation-sign-in",
                "Allow the automation daily-report (version 7) to use the sign-in tokenkey:appstoreconnect:release at api.appstoreconnect.apple.com/v1/apps.",
            ),
            (
                "automation-new-sign-in",
                "Allow the automation daily-report (version 7) to use the new sign-in for appstoreconnect at api.appstoreconnect.apple.com/v1/apps.",
            ),
            (
                "automation-three-items",
                "Allow the automation daily-report (version 7) to use the secret hetzner for api.hetzner.cloud, and 2 more. 3 requests, listed in Alfonso.",
            ),
            (
                "secret-delete",
                "Delete the secret hetzner.",
            ),
            (
                "secret-delete-everywhere",
                "Delete the secret hetzner on all your computers.",
            ),
            (
                "plugin-connect",
                "Connect the plugin sample-plugin and give it read access to apikey:openai until you remove it, and 1 more. 2 permissions, listed in Alfonso.",
            ),
            (
                "plugin-more-access",
                "Give the plugin sample-plugin read access to apikey:openai until you remove it.",
            ),
            (
                "card-six-records",
                "Allow Fonso agent_4444444444444444 to use the secret hetzner for api.hetzner.cloud until you remove it, and 5 more. 6 permissions, listed in Alfonso.",
            ),
            (
                "card-keys-and-connection",
                "Allow the automation report-1 (version 7) to use the secret hetzner for api.hetzner.cloud until you remove it, and 3 more. 4 permissions, listed in Alfonso.",
            ),
            (
                "recovery-passkey",
                "Make a recovery file that your passkey opens, for the recovery key 0123456789abcdef.",
            ),
        ]
        .map(|(name, question)| (name, question.to_owned()))
    );
    assert!(asked.iter().all(|(_, text)| text.chars().count() <= 200));
}

/// The question names signing in, and first the websites, because those are what the person
/// knows. A permission for the use of the login alone keeps its words.
#[test]
fn approver_text_says_when_a_yes_also_covers_signing_in() {
    let rig = Rig::new("approver-sign-in");
    let fp = rig.fingerprint.as_str();
    let named = |text: &ApproverText| {
        rig.read_named(text, NOW as u64, &|_| Some("Fern".into()))
            .unwrap()
            .question()
            .to_owned()
    };
    let permission = |origins: &[&str], workers, sign_in, decision| {
        let mut input = texts::grant_of(vec![texts::login_row(origins, workers, sign_in)]);
        input.decision = decision;
        texts::permission(fp, input)
    };
    let one = ["https://example.com"];
    let two = ["https://a.example.com", "https://b.example.com"];
    let answer = |origins: &[&str], duration| {
        let statement = texts::sign_in_statement(1, AGENT, origins);
        texts::secret_envelope(fp, vec![statement], "allow", duration)
    };
    for (text, question) in [
        (
            permission(&one, false, true, Decision::Use),
            "Allow Fern (agent …4444) to sign in to https://example.com with the secret \
             example-login until you remove it.",
        ),
        (
            permission(&two, true, true, Decision::Use),
            "Allow Fern (agent …4444) and its workers to sign in to https://a.example.com and \
             https://b.example.com with the secret example-login until you remove it.",
        ),
        (
            permission(&one, false, true, Decision::KeepExisting),
            "Let Fern (agent …4444) keep signing in to https://example.com with the secret \
             example-login until you remove it.",
        ),
        (
            permission(&one, false, false, Decision::Use),
            "Allow Fern (agent …4444) to use the secret example-login for https://example.com \
             until you remove it.",
        ),
        (
            answer(&one, "once"),
            "Allow Fern (agent …4444) to sign in to https://example.com with the secret \
             example-login once.",
        ),
        (
            answer(&two, "session"),
            "Allow Fern (agent …4444) to sign in to https://a.example.com and \
             https://b.example.com with the secret example-login for a day.",
        ),
    ] {
        assert_eq!(named(&text), question);
    }

    // No other decision has words for it, so the text isn't signed.
    for decision in [Decision::Install, Decision::InstallAndUse] {
        rig.refuses(
            &permission(&one, false, true, decision),
            "a decision without words for signing in",
        );
    }
    // The member stands only with `true`.
    let statement = texts::sign_in_statement(1, AGENT, &one);
    let mut denied: Value = serde_json::from_slice(&statement).unwrap();
    denied["sign_in"] = json!(false);
    let denied = texts::secret_envelope(fp, vec![texts::jcs(&denied)], "allow", "once");
    rig.refuses(&denied, "a statement that says false");
}

/// Every change of what is allowed gives another question.
#[test]
fn approver_text_questions_follow_the_holder_place_decision_and_duration() {
    let rig = Rig::new("approver-question-changes");
    let fp = rig.fingerprint.as_str();
    let distinct = |what: &str, questions: Vec<String>| {
        let count = questions.len();
        assert_eq!(
            questions.iter().collect::<BTreeSet<_>>().len(),
            count,
            "{what}: {questions:#?}"
        );
    };

    let grant = |change: &dyn Fn(&mut cingulate_grant::GrantInput)| {
        let mut input = texts::one_bot();
        change(&mut input);
        rig.question(&texts::permission(fp, input))
    };
    distinct(
        "permission",
        vec![
            grant(&|_| ()),
            grant(&|g| g.rows = vec![bot_row("agent_5555", "20418", "example-org/demo")]),
            grant(&|g| g.rows = vec![bot_row(AGENT, "20419", "example-org/demo")]),
            grant(&|g| g.rows = vec![bot_row(AGENT, "20418", "example-org/other")]),
            grant(&|g| g.decision = Decision::KeepExisting),
            grant(&|g| g.decision = Decision::Install),
            grant(&|g| g.decision = Decision::InstallAndUse),
            grant(&|g| g.expires_at_ms = Some(NOW + 86_400_000)),
            grant(&|g| g.expires_at_ms = Some(NOW + 2 * 86_400_000)),
            grant(&|g| g.computers = vec![OTHER_MACHINE.into()]),
            grant(&|g| g.computers = vec![MACHINE.into(), OTHER_MACHINE.into()]),
            grant(&|g| *g = texts::bots(2)),
            grant(&|g| *g = texts::bots(39)),
        ],
    );

    let agent = |id: &str, workers| Holder::Agent {
        agent_id: id.into(),
        workers: Some(workers),
    };
    let secret_row = |holder, host| {
        rig.question(&texts::permission(
            fp,
            texts::grant_of(vec![texts::secret_row(holder, host)]),
        ))
    };
    distinct(
        "secret permission",
        vec![
            secret_row(agent(AGENT, false), "api.hetzner.cloud"),
            secret_row(agent("agent_5555", false), "api.hetzner.cloud"),
            secret_row(agent(AGENT, true), "api.hetzner.cloud"),
            secret_row(agent(AGENT, false), "dns.hetzner.com"),
            secret_row(texts::flow_holder(), "api.hetzner.cloud"),
            secret_row(
                Holder::Package {
                    name: "sample".into(),
                },
                "api.hetzner.cloud",
            ),
        ],
    );

    let api = texts::api_scope("api.hetzner.cloud");
    let ask = |statement, decision: &str, duration: &str| {
        rig.question(&texts::secret_envelope(
            fp,
            vec![statement],
            decision,
            duration,
        ))
    };
    let used = |call: &SecretUse, scope: &SecretScope, asker: &str| {
        texts::use_statement(1, call, scope, asker)
    };
    let usual = texts::web_call(Some(AGENT));
    let mut worker = texts::web_call(Some(AGENT));
    worker.scope.kind = "worker".into();
    let mut team = texts::web_call(Some(AGENT));
    team.coverage = "agent_and_workers".into();
    let mut other_session = texts::web_call(None);
    other_session.scope.scope_ref = "session-2".into();
    distinct(
        "secret answer",
        vec![
            ask(used(&usual, &api, ""), "allow", "once"),
            ask(used(&usual, &api, ""), "allow", "hour"),
            ask(used(&usual, &api, ""), "allow", "session"),
            ask(used(&usual, &api, ""), "allow", "permanent"),
            ask(
                used(&texts::web_call(Some("agent_5555")), &api, ""),
                "allow",
                "once",
            ),
            ask(used(&texts::web_call(None), &api, ""), "allow", "once"),
            ask(used(&other_session, &api, ""), "allow", "once"),
            ask(used(&worker, &api, ""), "allow", "once"),
            ask(used(&team, &api, ""), "allow", "permanent"),
            ask(
                used(&usual, &texts::api_scope("dns.hetzner.com"), ""),
                "allow",
                "once",
            ),
            ask(
                used(
                    &usual,
                    &SecretScope::SiteLogin {
                        origin: "https://hetzner.com".into(),
                    },
                    "",
                ),
                "allow",
                "once",
            ),
            ask(used(&usual, &api, texts::OTHER_MEMBER), "allow", "once"),
            ask(texts::delete_statement(1, false), "delete", "none"),
            ask(texts::delete_statement(1, true), "delete", "none"),
        ],
    );

    let mut next_version = texts::flow();
    next_version.version += 1;
    let mut other_flow = texts::flow();
    other_flow.flow_id = "weekly-report".into();
    let flow = |name, host, flow| {
        ask(
            texts::flow_statement(1, name, host, flow),
            "allow",
            "version",
        )
    };
    let several = |last| {
        rig.question(&texts::secret_envelope(
            fp,
            (1..=last)
                .map(|n| texts::flow_entry_statement(n, false, true))
                .collect(),
            "allow",
            "version",
        ))
    };
    distinct(
        "automation",
        vec![
            flow("hetzner", "api.hetzner.cloud", &texts::flow()),
            flow("hetzner", "api.hetzner.cloud", &next_version),
            flow("hetzner", "api.hetzner.cloud", &other_flow),
            flow("other", "api.hetzner.cloud", &texts::flow()),
            flow("hetzner", "dns.hetzner.com", &texts::flow()),
            several(1),
            several(2),
            several(16),
        ],
    );

    let mut other_command = texts::sudo().members();
    other_command["command"] = json!("apt purge");
    let other_command = LocalUse::from_value(&other_command).unwrap();
    let local = |name, local, duration| {
        ask(
            texts::local_statement(1, name, local, false),
            "allow",
            duration,
        )
    };
    distinct(
        "local use",
        vec![
            local("sudo-password", &texts::sudo(), "once"),
            local("sudo-password", &other_command, "once"),
            local("signing:deploy", &texts::ssh("server.example.org"), "once"),
            local("signing:deploy", &texts::ssh("server.example.net"), "once"),
            local("signing:deploy", &texts::ssh("server.example.org"), "hour"),
            local("signing:other", &texts::ssh("server.example.org"), "once"),
        ],
    );

    let changed = |base: &Value, member: &str, value: Value| {
        let mut changed = base.clone();
        changed[member] = value;
        changed
    };

    let base = texts::added_access_statement();
    let grant = |selector: &str, operation: &str| json!([{"selector_kind":"exact","selector":selector,"operation":operation}]);
    let mut accesses = vec![
        rig.question(&texts::access(fp, &base)),
        rig.question(&texts::access(fp, &texts::plugin_statement())),
    ];
    for (member, value) in [
        ("principal", json!("enrolled:other-plugin")),
        ("grants", grant("apikey:other", "read")),
        ("grants", grant("apikey:openai", "list")),
        ("computer", json!(texts::OTHER_MEMBER)),
    ] {
        accesses.push(rig.question(&texts::access(fp, &changed(&base, member, value))));
    }
    distinct("plugin access", accesses);

    distinct(
        "recovery passkey",
        vec![
            rig.question(&texts::passkey(fp, texts::MEMBER, "0123456789abcdef")),
            rig.question(&texts::passkey(fp, texts::OTHER_MEMBER, "0123456789abcdef")),
            rig.question(&texts::passkey(fp, texts::MEMBER, "0123456789abcdee")),
        ],
    );
}

/// Every question that names a Fonso shows the looked-up name beside the end of its id, and
/// the signed bytes stay what they were.
#[test]
fn approver_text_names_an_email_address_and_a_website_in_the_librarys_words() {
    let rig = Rig::new("approver-question-places");
    for (kind, key, words) in [
        (
            ResourceKind::Email,
            "exact:press@example.com",
            " for email with press@example.com",
        ),
        (
            ResourceKind::Email,
            "domain:example.com",
            " for email with anyone at example.com",
        ),
        (
            ResourceKind::Website,
            "site:https://www.example.com",
            " on www.example.com only",
        ),
        (ResourceKind::Website, "public", " on all public websites"),
    ] {
        let holder = Holder::Agent {
            agent_id: AGENT.into(),
            workers: None,
        };
        let mut row = texts::secret_row(holder, "x.test");
        row.subject = Subject {
            kind: SubjectKind::Ability,
            id: "browser".into(),
            destination: None,
        };
        row.resource = Some(Resource {
            kind,
            key: key.into(),
            label: cingulate_grant::resource_label(kind, key).unwrap(),
        });
        let mut input = texts::grant_of(vec![row]);
        input.issuer = "cerebellum".into();
        let question = rig.question(&texts::permission(&rig.fingerprint, input));
        assert!(question.contains(words), "{question}");
    }
}

#[test]
fn approver_text_names_the_fonso_and_keeps_the_end_of_its_id() {
    let rig = Rig::new("approver-fonso-names");
    let asked = std::cell::RefCell::new(BTreeSet::new());
    for (kind, text) in texts::every_kind(&rig.fingerprint) {
        let plain = rig.question(&text);
        let named = rig
            .read_named(&text, NOW as u64, &|id| {
                asked.borrow_mut().insert(id.to_owned());
                Some("Cedar".into())
            })
            .unwrap();
        assert_eq!(
            named.confirmed(),
            Some((text.input.as_slice(), None)),
            "{kind}"
        );
        assert_eq!(
            named.question(),
            plain.replace(&format!("Fonso {AGENT}"), "Cedar (agent …4444)"),
            "{kind}"
        );
        // A name that isn't fit for the question gives the question without a name.
        for bad in ["Cedar\nOak".to_owned(), "n".repeat(41), "Oak) once".into()] {
            let read = rig.read_named(&text, NOW as u64, &|_| Some(bad.clone()));
            assert_eq!(read.unwrap().question(), plain, "{kind} {bad:?}");
        }
    }
    assert_eq!(asked.into_inner(), BTreeSet::from([AGENT.to_owned()]));
}

/// A name too long for the line is cut, but two different names never read the same.
#[test]
fn approver_text_long_names_stay_apart_and_unreadable_ones_are_refused() {
    let rig = Rig::new("approver-long-names");
    let fp = rig.fingerprint.as_str();
    let ask = |agent: &str| {
        rig.read(&texts::secret_envelope(
            fp,
            vec![texts::use_statement(
                1,
                &texts::web_call(Some(agent)),
                &texts::api_scope("api.hetzner.cloud"),
                "",
            )],
            "allow",
            "once",
        ))
        .map(|text| text.question().to_owned())
    };
    let long = |middle: &str| format!("{}{middle}{}", "a".repeat(200), "z".repeat(200));
    let (one, two) = (ask(&long("1")).unwrap(), ask(&long("2")).unwrap());
    assert_ne!(one, two);
    for question in [&one, &two] {
        assert_eq!(question.chars().count(), 200, "{question}");
        assert!(question.contains("aaaa") && question.contains("zzzz"));
        assert!(question.ends_with(" for api.hetzner.cloud once."));
    }
    for agent in ["", " agent", "agent\n", "a\u{200b}b", "a\u{202e}b"] {
        assert_eq!(ask(agent), Err(TextNotSignable::default()), "{agent:?}");
    }
}

#[test]
fn approver_text_shows_the_bots_name_when_the_vault_knows_it() {
    let rig = Rig::new("approver-bot-name");
    rig.store
        .create(
            "github_app:example-bot",
            &crate::VaultRecord::new_static(
                crate::CredentialKind::ApiKey,
                "test",
                b"fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    rig.store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET github_app_id = '20418', github_app_slug = 'example-bot'",
                [],
            )
        })
        .unwrap();
    let question = rig.question(&texts::permission(&rig.fingerprint, texts::one_bot()));
    assert!(question.contains(" the bot example-bot in "), "{question}");
}

#[test]
fn approver_text_refuses_wrong_digests_keys_and_statement_kinds() {
    let rig = Rig::new("approver-refusals");
    let fp = rig.fingerprint.clone();
    let stranger = "cd".repeat(32);
    let kinds = texts::every_kind(&fp);
    let strangers = texts::every_kind(&stranger);
    assert_eq!(kinds.len(), strangers.len());
    for ((name, text), (_, foreign)) in kinds.iter().zip(&strangers) {
        assert!(rig.read(text).is_ok(), "{name}");
        rig.refuses(foreign, name);

        // Another statement of the same kind, whose digest the envelope doesn't hold.
        let mut other = text.clone();
        let mut statement: Value = serde_json::from_slice(&other.statements[0]).unwrap();
        let time = ["request_expires_at_ms", "expires_at_ms", "deliver_until_ms"]
            .into_iter()
            .find(|member| statement.get(member).is_some())
            .unwrap();
        statement[time] = json!(statement[time].as_i64().unwrap() + 1);
        other.statements[0] = texts::jcs(&statement);
        rig.refuses(&other, name);

        let mut missing = text.clone();
        missing.statements.pop();
        rig.refuses(&missing, name);
        let mut extra = text.clone();
        extra.statements.push(text.statements[0].clone());
        rig.refuses(&extra, name);

        let mut payload = text.clone();
        payload.payloads = match text.payloads {
            Some(_) => None,
            None => Some(vec![b"{}".to_vec()]),
        };
        rig.refuses(&payload, name);

        // Another version or an additional member of the text itself.
        let mut input: Value = serde_json::from_slice(&text.input).unwrap();
        input["extra"] = json!(true);
        rig.refuses(
            &ApproverText {
                input: texts::jcs(&input),
                ..text.clone()
            },
            name,
        );
        input.as_object_mut().unwrap().remove("extra");
        let tag = if input.get("v").is_some() {
            "v"
        } else {
            "kind"
        };
        input[tag] = json!(input[tag].as_str().unwrap().replace("/v1", "/v9"));
        rig.refuses(
            &ApproverText {
                input: texts::jcs(&input),
                ..text.clone()
            },
            name,
        );
        let mut spaced = text.clone();
        spaced.input.push(b' ');
        rig.refuses(&spaced, name);
    }
    for unknown in [
        &b"{}"[..],
        b"null",
        b"not json",
        br#"{"v":"ck-config-consent-local/v1"}"#,
    ] {
        rig.refuses(
            &ApproverText {
                input: unknown.to_vec(),
                statements: vec![b"{}".to_vec()],
                ..ApproverText::default()
            },
            "unknown text",
        );
    }

    let mut swapped = kinds
        .iter()
        .find(|(name, _)| *name == "automation-three-items")
        .unwrap()
        .1
        .clone();
    swapped.statements.swap(0, 1);
    rig.refuses(&swapped, "statements in another order");
}

/// The envelope holds the right digest, but of a statement that belongs to another kind of
/// envelope, or that says more than the vault can read.
#[test]
fn approver_text_refuses_a_statement_the_vault_would_not_write() {
    let rig = Rig::new("approver-statement-kinds");
    let fp = rig.fingerprint.as_str();
    let api = texts::api_scope("api.hetzner.cloud");
    let usual = texts::use_statement(1, &texts::web_call(Some(AGENT)), &api, "");
    let read = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();

    let foreign = [texts::jcs(&texts::plugin_statement())];
    for statement in foreign {
        for (decision, duration) in [("allow", "once"), ("allow", "version"), ("delete", "none")] {
            let text = texts::secret_envelope(fp, vec![statement.clone()], decision, duration);
            rig.refuses(&text, "another envelope's statement");
        }
    }
    for tag in [
        "ck-vault-access-envelope/v1",
        "ck-broker-action-envelope/v1",
        "ck-vault-recovery-passkey-envelope/v1",
    ] {
        rig.refuses(&texts::envelope(fp, tag, "request_id", usual.clone()), tag);
    }

    let mut deleted = read(&texts::delete_statement(1, true));
    deleted["all_computers"] = json!(false);
    let mut version = read(&usual);
    version["v"] = json!("ck-secret-use-statement/v9");
    let mut member = read(&usual);
    member["note"] = json!("also everything else");
    let mut offered = read(&usual);
    offered["durations"] = json!(["once", "forever"]);
    let mut scope = read(&usual);
    scope["use"]["also"] = json!("another.host");
    let mut coverage = read(&usual);
    coverage["coverage"] = json!("everyone");
    let mut asker = read(&usual);
    asker["asking_member_id"] = json!(texts::OTHER_MEMBER);
    for (why, statement, decision, duration) in [
        ("delete everywhere, but not", deleted, "delete", "none"),
        ("unknown version", version, "allow", "once"),
        ("unknown member", member, "allow", "once"),
        ("unknown duration", offered, "allow", "once"),
        ("unknown scope member", scope, "allow", "once"),
        ("unknown coverage", coverage, "allow", "once"),
        ("asker in a version without one", asker, "allow", "once"),
    ] {
        let text = texts::secret_envelope(fp, vec![texts::jcs(&statement)], decision, duration);
        rig.refuses(&text, why);
    }
    let duplicate = String::from_utf8(usual.clone()).unwrap().replacen(
        '{',
        "{\"coverage\":\"agent_and_workers\",",
        1,
    );
    rig.refuses(
        &texts::secret_envelope(fp, vec![duplicate.into_bytes()], "allow", "once"),
        "duplicate member",
    );

    for (why, statement, decision, duration) in [
        (
            "delete as allow",
            texts::delete_statement(1, false),
            "allow",
            "once",
        ),
        ("allow as delete", usual.clone(), "delete", "none"),
        (
            "duration the card did not offer",
            usual.clone(),
            "allow",
            "version",
        ),
        (
            "fleet card for an hour",
            texts::fleet_use_statement(1, &texts::web_call(Some(AGENT)), &api),
            "allow",
            "hour",
        ),
    ] {
        rig.refuses(
            &texts::secret_envelope(fp, vec![statement], decision, duration),
            why,
        );
    }

    // "Once" with an end in a year.
    let text = texts::secret_envelope(fp, vec![usual], "allow", "once");
    let mut envelope = read(&text.input);
    envelope["grant_expires_at_ms"] = json!(NOW + 365 * 86_400_000);
    rig.refuses(
        &ApproverText {
            input: texts::jcs(&envelope),
            ..text
        },
        "another end than the duration says",
    );
}

#[test]
fn approver_text_refuses_records_other_than_readable_permissions() {
    use cortexkit_fleet_records::{signing_input, Computers, Record, Revoke, Setting, Signer};
    let rig = Rig::new("approver-records");
    let fp = rig.fingerprint.as_str();
    let signer = Signer::Device {
        fingerprint: fp.into(),
    };
    let revoke = Record::Revoke(Revoke {
        id: "1".repeat(32),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers: Computers::Fleet,
        cancels: vec![cortexkit_fleet_records::Cancel::Grant {
            grant_id: "2".repeat(32),
            row_key: None,
            action_id: None,
        }],
        issued_at_ms: NOW as u64,
    });
    let setting = Record::Setting(Setting {
        id: "1".repeat(32),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        subject: cortexkit_fleet_records::SettingSubject {
            guard: "claustrum".into(),
            key: "mode".into(),
        },
        value_digest: "3".repeat(64),
        supersedes: None,
        generation: 1,
        issued_at_ms: NOW as u64,
    });
    for record in [revoke, setting] {
        rig.refuses(
            &ApproverText {
                input: signing_input(&record, &signer),
                statements: vec![record.canonical_bytes().unwrap()],
                payloads: Some(vec![b"{}".to_vec()]),
                ..ApproverText::default()
            },
            "not a permission",
        );
    }
    // As a computer's key: that signature would be read as the vault's, not a person's.
    let text = texts::permission(fp, texts::one_bot());
    let record = Record::decode(&text.statements[0]).unwrap();
    rig.refuses(
        &ApproverText {
            input: signing_input(
                &record,
                &Signer::Computer {
                    box_id: MACHINE.into(),
                },
            ),
            ..text.clone()
        },
        "a computer's signature",
    );
    let other = texts::permission(fp, texts::bots(1));
    rig.refuses(
        &ApproverText {
            payloads: other.payloads,
            ..text
        },
        "another payload",
    );

    // A label that says less than its digest allows.
    let mut mislabelled = texts::one_bot();
    let group = &mut mislabelled.rows[0].groups[0];
    group.label = "Only look".into();
    rig.refuses(&texts::permission(fp, mislabelled), "a false label");
}

/// One signature for a card: the text is the sorted digests of exactly its parts.
#[test]
fn approver_text_reads_a_card_only_with_the_list_of_all_its_parts() {
    let rig = Rig::new("approver-card");
    let fp = rig.fingerprint.as_str();
    let six = texts::card(fp, texts::six_grants(), None);
    let digests = |text: &ApproverText| -> Vec<String> {
        let list: Value = serde_json::from_slice(&text.input).unwrap();
        serde_json::from_value(list["digests"].clone()).unwrap()
    };
    assert_eq!(digests(&six).len(), 6);
    assert_eq!(
        rig.question(&six),
        format!(
            "Allow Fonso {AGENT} to use the secret hetzner for api.hetzner.cloud until you \
             remove it, and 5 more. 6 permissions, listed in Alfonso."
        )
    );
    let with_list = |list: Vec<String>| ApproverText {
        input: texts::list_text(fp, &list),
        ..six.clone()
    };
    let mut descending = digests(&six);
    descending.reverse();
    let mut twice = digests(&six);
    twice[1] = twice[0].clone();
    let mut other = digests(&six);
    other[5] = "f".repeat(64);
    let mut fewer = digests(&six);
    fewer.pop();
    for (why, list) in [
        ("descending", descending),
        ("a digest twice", twice),
        ("another digest", other),
        ("a digest less", fewer),
    ] {
        rig.refuses_part(&with_list(list), None, why);
    }

    // In another order on the card, the same text is signed; the question follows the card.
    let mut reordered = six.clone();
    reordered.statements.rotate_left(1);
    reordered.payloads.as_mut().unwrap().rotate_left(1);
    assert!(rig
        .question(&reordered)
        .starts_with("Allow the automation report-1 "));

    // One bad part among good ones, with a list that names it as it is.
    let faulty = |index: usize, change: &dyn Fn(&mut ApproverText)| {
        let mut text = six.clone();
        change(&mut text);
        texts::relist(fp, &mut text);
        rig.refuses_part(&text, Some(FaultyPart::Record(index)), "one bad record");
    };
    faulty(3, &|text| text.statements[3].push(b' '));
    faulty(5, &|text| text.payloads.as_mut().unwrap()[5].push(b' '));
    faulty(2, &|text| text.payloads.as_mut().unwrap().swap(2, 4));
    faulty(4, &|text| {
        text.statements[4] = text.statements[1].clone();
        let payloads = text.payloads.as_mut().unwrap();
        payloads[4] = payloads[1].clone();
    });
    let mut missing = six.clone();
    missing.payloads.as_mut().unwrap().pop();
    rig.refuses_part(&missing, None, "a payload less");

    // Each number of parts has exactly one form.
    let mut single = texts::permission(fp, texts::one_bot());
    texts::relist(fp, &mut single);
    rig.refuses_part(&single, None, "a list of one");
    let one_of_six = ApproverText {
        input: texts::permission(fp, texts::six_grants().remove(0)).input,
        ..six.clone()
    };
    rig.refuses_part(&one_of_six, None, "one record's text for six records");
}

#[test]
fn approver_text_reads_2_to_64_parts_and_refuses_65() {
    let rig = Rig::new("approver-card-limit");
    let fp = rig.fingerprint.as_str();
    let connection = || {
        let statement = texts::flow_entry_statement(1, true, true);
        texts::secret_envelope(fp, vec![statement], "allow", "version")
    };
    let records = |count| texts::card(fp, texts::automation_grants(count), None);
    let mixed = |count| texts::card(fp, texts::automation_grants(count), Some(connection()));
    for (text, permissions) in [
        (records(2), 2),
        (records(64), 64),
        (mixed(1), 2),
        (mixed(63), 64),
    ] {
        let question = rig.question(&text);
        let count = format!(" {permissions} permissions, listed in Alfonso.");
        assert!(question.ends_with(&count), "{question}");
    }
    rig.refuses_part(&records(65), None, "65 records");
    rig.refuses_part(&mixed(64), None, "64 records and an envelope");
}

/// The first two permissions stand in the question if both fit, otherwise the first one.
#[test]
fn approver_text_names_two_permissions_of_a_card_when_they_fit() {
    let rig = Rig::new("approver-card-two");
    let fp = rig.fingerprint.as_str();
    let grants = |count: usize| -> Vec<_> {
        (0..count)
            .map(|n| {
                let holder = Holder::Package {
                    name: format!("p{n}"),
                };
                texts::grant_of(vec![texts::secret_row(holder, "a.example")])
            })
            .collect()
    };
    let one = "llow the plugin p0 to use the secret hetzner for a.example until you remove it";
    let two = one.replace("p0", "p1");
    assert_eq!(
        rig.question(&texts::card(fp, grants(2), None)),
        format!("A{one}, and a{two}. 2 permissions, listed in Alfonso.")
    );
    let question = rig.question(&texts::card(fp, grants(3), None));
    assert_eq!(
        question,
        format!("A{one}, and 2 more. 3 permissions, listed in Alfonso.")
    );
}

/// An automation's card: records and the envelope for its connections, one signature.
#[test]
fn approver_text_reads_records_and_an_envelope_as_one_card() {
    let rig = Rig::new("approver-card-envelope");
    let fp = rig.fingerprint.as_str();
    let card = texts::keys_and_connection(fp);
    assert_eq!(
        rig.question(&card),
        "Allow the automation report-1 (version 7) to use the secret hetzner for \
         api.hetzner.cloud until you remove it, and 3 more. 4 permissions, listed in Alfonso."
    );
    let with = |change: &dyn Fn(&mut Value), statements: Option<Vec<Vec<u8>>>| {
        let mut text = card.clone();
        let part = text.envelope.as_mut().unwrap();
        let mut envelope: Value = serde_json::from_slice(&part.envelope).unwrap();
        change(&mut envelope);
        part.envelope = texts::jcs(&envelope);
        if let Some(statements) = statements {
            part.statements = statements;
        }
        texts::relist(fp, &mut text);
        text
    };
    assert!(rig.read(&with(&|_| (), None)).is_ok());
    let deleting = texts::secret_envelope(
        fp,
        vec![texts::delete_statement(1, false)],
        "delete",
        "none",
    );
    for (why, text) in [
        ("deny", with(&|e| e["decision"] = json!("deny"), None)),
        (
            "another key",
            with(&|e| e["device_fingerprint"] = json!("cd".repeat(32)), None),
        ),
        (
            "another version",
            with(&|e| e["v"] = json!("ck-secret-use-envelope/v9"), None),
        ),
        ("no statement", with(&|_| (), Some(vec![]))),
        (
            "another statement",
            with(
                &|_| (),
                Some(vec![texts::flow_entry_statement(2, true, true)]),
            ),
        ),
        (
            "a delete",
            texts::card(fp, texts::automation_grants(3), Some(deleting)),
        ),
    ] {
        rig.refuses_part(&text, Some(FaultyPart::Envelope), why);
    }

    let mut unlisted = card.clone();
    unlisted.envelope = None;
    rig.refuses_part(
        &unlisted,
        None,
        "the list names an envelope that isn't there",
    );
    let mut unnamed = texts::card(fp, texts::automation_grants(3), None);
    unnamed.envelope = card.envelope.clone();
    rig.refuses_part(&unnamed, None, "the list doesn't name the envelope");
    // An envelope beside a text that isn't a list.
    let mut beside = texts::permission(fp, texts::one_bot());
    beside.envelope = card.envelope.clone();
    rig.refuses_part(&beside, None, "beside a single record");
}

/// The last accepted and the first refused issue time.
#[test]
fn approver_text_refuses_an_approval_stored_up_for_later() {
    let rig = Rig::new("approver-future");
    let skew = crate::agent_secret::SECRET_ISSUE_SKEW_LIMIT_MS as u64;
    for (name, text) in texts::every_kind(&rig.fingerprint) {
        assert!(rig.read_at(&text, NOW as u64 - skew).is_ok(), "{name}");
        assert!(rig.read_at(&text, NOW as u64 - skew - 1).is_err(), "{name}");
    }
}

/// The statement fixtures that have no public encoder are what the vault itself writes.
#[test]
fn approver_text_reads_a_real_plugin_statement() {
    let rig = Rig::new("approver-real-access");
    // The vault only files a card when a device exists that can answer it.
    rig.store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms) \
                 VALUES ('phone', 'pairing', zeroblob(32), zeroblob(65), 0)",
                [],
            )
        })
        .unwrap();
    let op: crate::AdminOpBody = serde_json::from_value(json!({
        "op":"admin.grant_create_v2", "v":2, "principal_kind":"reserved",
        "principal_id":"sample-module", "selector_kind":"exact", "selector":"apikey:openai",
        "operation":"read",
    }))
    .unwrap();
    let crate::store::AccessRequestOutcome::File(filing) = rig
        .store
        .request_access("approver-real-access-01", &op, || NOW)
        .unwrap()
    else {
        panic!("the request files a card");
    };
    let statement = base64::Engine::decode(
        &base64::prelude::BASE64_URL_SAFE_NO_PAD,
        filing.statement_b64url,
    )
    .unwrap();
    let statement: Value = serde_json::from_slice(&statement).unwrap();
    let question = rig.question(&texts::access(&rig.fingerprint, &statement));
    assert_eq!(
        question,
        "Give the CortexKit module sample-module read access to apikey:openai until you remove it."
    );
}

// ---- the signature -------------------------------------------------------------------

#[test]
fn approver_signature_passes_the_vaults_own_verifier_for_every_envelope() {
    let rig = Rig::new("approver-verifiers");
    for (name, text) in texts::every_kind(&rig.fingerprint) {
        let digest = fingerprint(&text.input);
        let signature = rig
            .store
            .sign_approver_text(MACHINE, rig.read(&text).unwrap())
            .unwrap()
            .unwrap()
            .input;
        assert_eq!(
            rig.audit().last().unwrap(),
            &("approver_key_sign".into(), Some(digest)),
            "{name}"
        );
        crate::agent_secret::verify_approval_signature(&text.input, &signature, &rig.public_key)
            .unwrap();
        let mut other = text.input.clone();
        other[0] ^= 1;
        assert!(crate::agent_secret::verify_approval_signature(
            &other,
            &signature,
            &rig.public_key
        )
        .is_err());

        let head: Value = serde_json::from_slice(&text.input).unwrap();
        let (key, fp) = (rig.public_key.as_slice(), rig.fingerprint.as_str());
        match head["v"].as_str() {
            Some("ck-secret-use-envelope/v1") => {
                ApprovalEnvelope::verify(&text.input, &signature, key, fp).unwrap();
            }
            Some("ck-vault-access-envelope/v1") => {
                crate::store::access_approval::AccessApprovalEnvelope::verify(
                    &text.input,
                    &signature,
                    key,
                    fp,
                )
                .unwrap();
            }
            Some("ck-vault-recovery-passkey-envelope/v1") => {
                // The signature is what matters here; the passkey payload has its own tests.
                crate::recovery::passkey_phone::Envelope::from_bytes(&text.input, fp).unwrap();
            }
            None if head["kind"] == "signature-list/v1" => {
                // The fixtures write this text out, and the check above is all that a reader
                // of one part adds to it. One record alone must not pass with the signature.
                assert!(name.starts_with("card-"));
                assert!(deliver(&rig, &text, &signature).is_err());
            }
            None => deliver(&rig, &text, &signature).unwrap(),
            other => panic!("{other:?}"),
        }
    }
}

/// The check every other computer makes of a permission record.
fn deliver(rig: &Rig, text: &ApproverText, signature: &[u8]) -> Result<(), String> {
    use cortexkit_fleet_records::{self as records, DeviceKey, Kind, Record, Signer};
    struct Book<'a>(&'a Rig);
    impl records::KeyBook for Book<'_> {
        fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
            (fingerprint == self.0.fingerprint).then(|| DeviceKey {
                public_key: self.0.public_key.clone(),
                registered_at_ms: 10,
                removed_after: None,
            })
        }
        fn computer(&self, _: &str) -> Vec<[u8; 32]> {
            Vec::new()
        }
    }
    let record = Record::decode(&text.statements[0]).unwrap();
    let signer = Signer::Device {
        fingerprint: rig.fingerprint.clone(),
    };
    let payload = &text.payloads.as_ref().unwrap()[0];
    let container = records::encode_container(&record, &signer, signature, Some(payload)).unwrap();
    records::verify(
        &container,
        &records::Context {
            expected_kinds: &[Kind::Grant],
            fleet_id: FLEET,
            machine_id: MACHINE,
            now_ms: NOW as u64,
            keys: &Book(rig),
            first_apply: true,
        },
    )
    .map(|_| ())
    .map_err(|error| format!("{error:?}"))
}

#[test]
fn approver_key_signs_only_while_it_is_the_registered_key_of_this_computer() {
    let rig = Rig::new("approver-registered");
    let text = || {
        rig.read(&texts::permission(&rig.fingerprint, texts::one_bot()))
            .unwrap()
    };
    let sign = |machine| rig.store.sign_approver_text(machine, text()).unwrap();
    assert!(sign(MACHINE).is_some());
    let audited = rig.audit().len();

    // Copied to another computer, the row is there but can't be used.
    assert_eq!(rig.store.approver_key(OTHER_MACHINE).unwrap(), None);
    assert!(sign(OTHER_MACHINE).is_none());

    // Alfonso registered a key of its own in place of this one.
    let own = public_half(&NewApproverKey::from_scalar_for_test(&[0x33; 32]).0);
    list(&rig.store, &own);
    assert!(!rig.store.approver_key(MACHINE).unwrap().unwrap().registered);
    assert!(sign(MACHINE).is_none());
    assert_eq!(rig.audit().len(), audited);

    // Deleting the old key leaves Alfonso's own key listed.
    rig.store.delete_approver_key(20).unwrap();
    assert_eq!(rig.store.fleet_desktop_key().unwrap(), Some(own));
    assert_eq!(rig.store.approver_key(MACHINE).unwrap(), None);
    assert!(sign(MACHINE).is_none());
}

/// A read for one key never signs with the key that took its place.
#[test]
fn approver_key_does_not_sign_a_text_read_for_an_earlier_key() {
    let rig = Rig::new("approver-replaced");
    let text = rig
        .read(&texts::permission(&rig.fingerprint, texts::one_bot()))
        .unwrap();
    rig.store.delete_approver_key(20).unwrap();
    let new = rig
        .store
        .keep_approver_key(MACHINE, NewApproverKey::generate().unwrap())
        .unwrap();
    assert_ne!(new.fingerprint, rig.fingerprint);
    list(&rig.store, &new.public_key);
    assert_eq!(rig.store.sign_approver_text(MACHINE, text).unwrap(), None);
}

// ---- keeping the key -------------------------------------------------------------------

#[test]
fn approver_key_is_made_once_and_audited_once_per_change() {
    let rig = Rig::new("approver-once");
    let again = rig
        .store
        .keep_approver_key(MACHINE, NewApproverKey::generate().unwrap())
        .unwrap();
    assert_eq!(again.public_key, rig.public_key);
    assert!(again.registered);
    assert!(rig.store.approver_key_withdrawals().unwrap().is_empty());

    rig.store.delete_approver_key(20).unwrap();
    rig.store.delete_approver_key(21).unwrap();
    assert_eq!(rig.store.approver_key(MACHINE).unwrap(), None);
    assert_eq!(rig.store.fleet_desktop_key().unwrap(), None);
    assert_eq!(
        rig.store.approver_key_withdrawals().unwrap(),
        std::slice::from_ref(&rig.fingerprint)
    );
    let hash = Some(rig.fingerprint.clone());
    assert_eq!(
        rig.audit(),
        [
            ("approver_key_create".into(), hash.clone()),
            ("approver_key_delete".into(), hash),
        ]
    );
    rig.store
        .finish_approver_key_withdrawal(&rig.fingerprint)
        .unwrap();
    assert!(rig.store.approver_key_withdrawals().unwrap().is_empty());
}

#[test]
fn approver_key_and_its_audit_row_commit_together() {
    for op in [
        "approver_key_create",
        "approver_key_sign",
        "approver_key_delete",
    ] {
        let rig = Rig::new(&format!("approver-atomic-{op}"));
        if op == "approver_key_create" {
            rig.store.delete_approver_key(20).unwrap();
        }
        let before = (
            rig.store.approver_key(MACHINE).unwrap(),
            rig.store.approver_key_withdrawals().unwrap(),
            rig.store.read_audit(None).unwrap(),
        );
        let trigger = format!(
            "CREATE TRIGGER cut AFTER INSERT ON audit_log WHEN NEW.op = '{op}' \
             BEGIN SELECT RAISE(FAIL, 'cut'); END;"
        );
        rusqlite::Connection::open(&rig.path)
            .unwrap()
            .execute_batch(&trigger)
            .unwrap();
        let failed = match op {
            "approver_key_create" => rig
                .store
                .keep_approver_key(MACHINE, NewApproverKey::generate().unwrap())
                .is_err(),
            "approver_key_sign" => {
                let text = texts::permission(&rig.fingerprint, texts::one_bot());
                rig.store
                    .sign_approver_text(MACHINE, rig.read(&text).unwrap())
                    .is_err()
            }
            _ => rig.store.delete_approver_key(20).is_err(),
        };
        assert!(failed, "{op}");
        let after = (
            rig.store.approver_key(MACHINE).unwrap(),
            rig.store.approver_key_withdrawals().unwrap(),
            rig.store.read_audit(None).unwrap(),
        );
        assert!(before == after, "{op}");
    }
}

#[test]
fn approver_key_is_sealed_and_survives_a_master_key_rotation() {
    let mut rig = Rig::new("approver-rotation");
    let sealed = |store: &EncryptedStore| {
        store
            .with_raw_conn(|conn| {
                conn.query_row("SELECT key_id, envelope FROM approver_key", [], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
            })
            .unwrap()
    };
    let before = sealed(&rig.store);
    assert!(!before.1.windows(32).any(|window| window == SCALAR));
    let text = texts::permission(&rig.fingerprint, texts::one_bot());
    let signature = rig
        .store
        .sign_approver_text(MACHINE, rig.read(&text).unwrap())
        .unwrap();

    let new = MasterKey::from_bytes([62; 32]);
    let new_id = new.key_id().to_hex();
    rig.store.rotate_master_key(new).unwrap();
    let after = sealed(&rig.store);
    assert_eq!(after.0, new_id);
    assert_ne!(after.1, before.1);
    assert_eq!(
        rig.store
            .sign_approver_text(MACHINE, rig.read(&text).unwrap())
            .unwrap(),
        signature
    );

    // Opened again with the new key, as after a restart.
    let Rig { path, store, .. } = rig;
    drop(store);
    let sqlite = open_sqlite(&descriptor(&path)).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([62; 32])).unwrap();
    let held = store.approver_key(MACHINE).unwrap().unwrap();
    assert!(held.registered);
    assert_eq!(held.public_key, rig.public_key);
    // What `ck auth verify-audit --store` checks.
    let mut read_only = crate::usable::open_store_read_only(&path).unwrap();
    let checked = crate::store::verify_store_snapshot(
        &mut read_only,
        None,
        Ok(MasterKey::from_bytes([62; 32])),
    )
    .unwrap();
    assert!(matches!(
        checked.database,
        crate::store::StoreDatabaseCheck::Ok
    ));
    assert_eq!(checked.audit.unwrap(), None);
}

#[test]
fn approver_key_that_does_not_open_is_replaced_and_never_stops_a_rotation() {
    for rotate in [false, true] {
        let mut rig = Rig::new(&format!("approver-damaged-{rotate}"));
        rig.store
            .with_raw_conn(|conn| conn.execute("UPDATE approver_key SET envelope = x'00'", []))
            .unwrap();
        assert_eq!(rig.store.approver_key(MACHINE).unwrap(), None);
        if rotate {
            rig.store
                .rotate_master_key(MasterKey::from_bytes([62; 32]))
                .unwrap();
        } else {
            let new = rig
                .store
                .keep_approver_key(MACHINE, NewApproverKey::generate().unwrap())
                .unwrap();
            assert_ne!(new.fingerprint, rig.fingerprint);
        }
        assert_eq!(
            rig.store.approver_key_withdrawals().unwrap(),
            [rig.fingerprint]
        );
    }
}

#[test]
fn approver_key_is_gone_after_a_restore() {
    let rig = Rig::new("approver-restore");
    let recovery = crate::recovery::RecoveryKey::new([0x43; 32]);
    let data = rig.path.parent().unwrap().to_owned();
    rig.store.publish_recovery_wrap(&data, &recovery).unwrap();
    let Rig {
        _root: root,
        path,
        store,
        fingerprint,
        ..
    } = rig;
    drop(store);
    let (restored, _, _) = crate::recovery::recover::RecoveryPreflight::open(&descriptor(&path))
        .unwrap()
        .authenticate(recovery)
        .unwrap()
        .commit()
        .unwrap();
    // Even on the computer that made it.
    for machine in [MACHINE, OTHER_MACHINE] {
        assert_eq!(restored.approver_key(machine).unwrap(), None);
    }
    let rows: i64 = restored
        .with_raw_conn(|conn| {
            conn.query_row("SELECT count(*) FROM approver_key", [], |row| row.get(0))
        })
        .unwrap();
    assert_eq!(rows, 0);
    assert_eq!(restored.approver_key_withdrawals().unwrap(), [fingerprint]);
    drop(root);
}

/// Everything that names, lists or moves what the vault holds.
#[test]
fn approver_key_shows_in_no_inventory_and_no_other_table() {
    let rig = Rig::new("approver-inventory");
    assert!(rig.store.list_meta().unwrap().is_empty());
    let credentials: i64 = rig
        .store
        .with_raw_conn(|conn| {
            conn.query_row("SELECT count(*) FROM credentials", [], |row| row.get(0))
        })
        .unwrap();
    assert_eq!(credentials, 0);
    let (envelope, tables) = rig
        .store
        .with_raw_conn(|conn| {
            let envelope: Vec<u8> =
                conn.query_row("SELECT envelope FROM approver_key", [], |row| row.get(0))?;
            let tables = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((envelope, tables))
        })
        .unwrap();
    for table in tables {
        let found: bool = rig
            .store
            .with_raw_conn(|conn| {
                let mut rows = conn.prepare(&format!("SELECT * FROM \"{table}\""))?;
                let width = rows.column_count();
                let mut rows = rows.query([])?;
                while let Some(row) = rows.next()? {
                    for column in 0..width {
                        use rusqlite::types::ValueRef;
                        if let ValueRef::Blob(bytes) | ValueRef::Text(bytes) =
                            row.get_ref(column)?
                        {
                            if bytes == envelope || bytes.windows(32).any(|w| w == SCALAR) {
                                return Ok(true);
                            }
                        }
                    }
                }
                Ok(false)
            })
            .unwrap();
        assert_eq!(found, table == "approver_key", "{table}");
    }
    let text = texts::permission(&rig.fingerprint, texts::one_bot());
    let debug = format!("{:?}", rig.read(&text).unwrap());
    assert_eq!(debug, "SignableText { .. }");
}

// ---- v3 elsewhere-delete reader -------------------------------------------------------

use crate::agent_secret::{DeleteStatementV3, DeleteStatementV3Item, SECRET_ISSUE_SKEW_LIMIT_MS};

const V3_COMPUTER: &str = "fed-computer:55555555555555555555555555555555";
const V3_COMPUTER_HEX: &str = "55555555555555555555555555555555";
const V3_TARGET_MACHINE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn v3_item(id_hex: &str, version: u64) -> DeleteStatementV3Item {
    DeleteStatementV3Item {
        item_id: id_hex.to_owned(),
        version,
    }
}

fn v3_statement_bytes(
    request_id: &str,
    name: &str,
    computer: &str,
    items: &[DeleteStatementV3Item],
    expiry: i64,
) -> Vec<u8> {
    DeleteStatementV3::new(request_id, texts::MEMBER, name, computer, items, expiry)
        .unwrap()
        .canonical_bytes()
        .unwrap()
}

fn v3_approval_text(
    fingerprint: &str,
    statements: Vec<Vec<u8>>,
    decision: &str,
    duration: &str,
    issued_at_ms: i64,
    grant_expires_at_ms: i64,
) -> ApprovalText {
    let items: Vec<Value> = statements
        .iter()
        .map(|bytes| {
            let value: Value = serde_json::from_slice(bytes).unwrap();
            json!({
                "request_id": value["request_id"],
                "statement_sha256": crate::store::sha256_hex_of_bytes(bytes),
            })
        })
        .collect();
    let mut envelope = json!({
        "v": "ck-secret-use-envelope/v1",
        "items": items,
        "decision": decision,
        "duration": duration,
        "grant_expires_at_ms": grant_expires_at_ms,
        "device_fingerprint": fingerprint,
        "issued_at_ms": issued_at_ms,
    });
    envelope.sort_all_objects();
    ApprovalText {
        input: serde_json::to_vec(&envelope).unwrap(),
        statements,
        ..ApprovalText::default()
    }
}

fn with_envelope(mut text: ApprovalText, edit: impl FnOnce(&mut Value)) -> ApprovalText {
    let mut envelope: Value = serde_json::from_slice(&text.input).unwrap();
    edit(&mut envelope);
    envelope.sort_all_objects();
    text.input = serde_json::to_vec(&envelope).unwrap();
    text
}

fn v3_reader<'a>(
    fingerprint: &'a str,
    now_ms: u64,
    fonso_name: &'a dyn Fn(&str) -> Option<String>,
) -> Reader<'a> {
    Reader {
        machine: MACHINE,
        fingerprint,
        now_ms,
        local_time: &texts::local_time,
        fonso_name,
    }
}

fn v3_read(
    rig: &Rig,
    text: &ApprovalText,
    now_ms: u64,
    roster: Option<&Value>,
    display_safe: fn(char) -> bool,
) -> Result<SignableText, TextNotSignable> {
    let no_fonso = |_: &str| None;
    rig.store
        .read_approver_text_with_computer_names(
            &v3_reader(&rig.fingerprint, now_ms, &no_fonso),
            text,
            roster,
            display_safe,
        )
        .unwrap()
}

fn v3_question(rig: &Rig, text: &ApprovalText, now_ms: u64, roster: Option<&Value>) -> String {
    v3_read(rig, text, now_ms, roster, allow_all_test_chars)
        .unwrap()
        .question()
        .to_owned()
}

fn v3_lookup(
    rig: &Rig,
    text: &ApprovalText,
    now_ms: u64,
) -> Result<Option<(String, i64)>, TextNotSignable> {
    let no_fonso = |_: &str| None;
    rig.store
        .approver_text_computer_lookup(&v3_reader(&rig.fingerprint, now_ms, &no_fonso), text)
}

fn allow_all_test_chars(_: char) -> bool {
    true
}

#[test]
fn approver_sign_v3_rechecks_cutoff_after_waiting_for_the_write_fence() {
    use std::{
        sync::{
            atomic::{AtomicI64, Ordering},
            mpsc,
        },
        thread,
    };

    let rig = Rig::new("v3-signer-fenced-cutoff");
    let expiry = NOW + 600_000;
    let statement = v3_statement_bytes(
        &texts::request_id(4),
        "sudo",
        V3_COMPUTER,
        &[v3_item(V3_COMPUTER_HEX, 1)],
        expiry,
    );
    let text = v3_approval_text(
        &rig.fingerprint,
        vec![statement],
        "delete",
        "none",
        NOW,
        expiry,
    );
    let (_, cutoff) = v3_lookup(&rig, &text, NOW as u64).unwrap().unwrap();
    let store = &rig.store;
    let before = rig.audit();
    let now = &AtomicI64::new(cutoff - 1);
    let still_live = || now.load(Ordering::SeqCst) < cutoff;
    let signable = rig.read_at(&text, (cutoff - 1) as u64).unwrap();
    let result = thread::scope(|scope| {
        let (fenced, fence_held) = mpsc::sync_channel(0);
        let (release, must_hold) = mpsc::sync_channel(0);
        let lock = scope.spawn(move || {
            store
                .fenced_write(|_| {
                    fenced.send(()).unwrap();
                    must_hold.recv().unwrap();
                    Ok(())
                })
                .unwrap();
        });
        fence_held.recv().unwrap();
        let (checked, outside_check) = mpsc::sync_channel(0);
        let signing = scope.spawn(move || {
            checked.send(still_live()).unwrap();
            store
                .sign_approver_text_while_live(MACHINE, signable, still_live)
                .unwrap()
        });
        let in_time_at_admission = outside_check.recv().unwrap();
        now.store(cutoff, Ordering::SeqCst);
        release.send(()).unwrap();
        lock.join().unwrap();
        assert!(in_time_at_admission);
        signing.join().unwrap()
    });
    assert_eq!(result.err(), Some(TextNotSignable::default()));
    assert_eq!(rig.audit(), before);

    now.store(cutoff - 1, Ordering::SeqCst);
    let signed = store
        .sign_approver_text_while_live(
            MACHINE,
            rig.read_at(&text, (cutoff - 1) as u64).unwrap(),
            still_live,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    crate::agent_secret::verify_approval_signature(&text.input, &signed.input, &rig.public_key)
        .unwrap();
    assert_eq!(rig.audit().len(), before.len() + 1);
}

fn refuse_fff9_test_char(c: char) -> bool {
    c != '\u{fff9}'
}

#[test]
fn approver_sign_v3_delete_elsewhere_question_and_signed_meaning_independent() {
    let rig = Rig::new("v3-signer-shared");
    let base_text = |statements: Vec<Vec<u8>>| {
        v3_approval_text(
            &rig.fingerprint,
            statements,
            "delete",
            "none",
            texts::NOW,
            texts::NOW + 600_000,
        )
    };
    let id_c1 = "000000000000000000000000000000c1";
    let id_c2 = "000000000000000000000000000000c2";
    let expiry = texts::NOW + 600_000;
    // Passed in reverse order: statement sorts by item id in canonical bytes.
    let statement_bytes = v3_statement_bytes(
        &texts::request_id(1),
        "sudo",
        V3_COMPUTER,
        &[v3_item(id_c2, 9), v3_item(id_c1, 3)],
        expiry,
    );
    let decoded = DeleteStatementV3::decode(&statement_bytes).unwrap();
    assert_eq!(decoded.items()[0].item_id, id_c1);
    assert_eq!(decoded.items()[1].item_id, id_c2);
    assert_eq!(decoded.computer(), V3_COMPUTER);
    let text = base_text(vec![statement_bytes.clone()]);

    let expected_cutoff = texts::NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1;
    assert_eq!(
        v3_lookup(&rig, &text, texts::NOW as u64).unwrap(),
        Some((V3_COMPUTER.to_owned(), expected_cutoff))
    );

    let roster_for = |target_name: Value| {
        json!({
            "self": {"fingerprint": "99999999999999999999999999999999", "name": "Oak"},
            "computers": [
                {"fingerprint": "22222222222222222222222222222222", "machine_id": MACHINE, "name": "ServingVault"},
                {"fingerprint": V3_COMPUTER_HEX, "machine_id": V3_TARGET_MACHINE, "name": target_name},
                {"fingerprint": "77777777777777777777777777777777", "machine_id": "77777777777777777777777777777777", "name": "Cedar"},
            ],
        })
    };
    let unique_roster = roster_for(json!("Birch"));
    let shared_roster = json!({
        "self": {"fingerprint": "99999999999999999999999999999999", "name": "Birch"},
        "computers": [{"fingerprint": V3_COMPUTER_HEX, "machine_id": V3_TARGET_MACHINE, "name": "Birch"}],
    });

    let named = v3_read(
        &rig,
        &text,
        texts::NOW as u64,
        Some(&unique_roster),
        allow_all_test_chars,
    )
    .unwrap();
    assert_eq!(
        named.question(),
        "Delete all synced copies of the saved password sudo for Birch?"
    );
    let shared = v3_read(
        &rig,
        &text,
        texts::NOW as u64,
        Some(&shared_roster),
        allow_all_test_chars,
    )
    .unwrap();
    assert_eq!(
        shared.question(),
        format!("Delete all synced copies of the saved password sudo for Birch ({V3_COMPUTER})?")
    );
    let id_alone = v3_read(&rig, &text, texts::NOW as u64, None, allow_all_test_chars).unwrap();
    assert_eq!(
        id_alone.question(),
        format!("Delete all synced copies of the saved password sudo for {V3_COMPUTER}?")
    );
    // Compatible entry point still asks with full target id and no label.
    let compatible = rig.read(&text).unwrap();
    assert_eq!(compatible.question(), id_alone.question());
    assert_ne!(named.question(), id_alone.question());

    // Independently, every variant signs the exact same validated envelope bytes, never
    // the statement bytes alone and never a question-specific payload.
    for signable in [named, shared, id_alone] {
        assert_eq!(signable.confirmed(), Some((text.input.as_slice(), None)));
        let signatures = rig
            .store
            .sign_approver_text(MACHINE, signable)
            .unwrap()
            .unwrap();
        crate::agent_secret::verify_approval_signature(
            &text.input,
            &signatures.input,
            &rig.public_key,
        )
        .unwrap();
        assert!(crate::agent_secret::verify_approval_signature(
            &statement_bytes,
            &signatures.input,
            &rig.public_key,
        )
        .is_err());
    }

    // Target id comes only from secret.computer: never serving vault member_id or writer.
    let no_target_entry = json!({
        "self": {"fingerprint": "22222222222222222222222222222222", "name": "ServingVault"},
        "computers": [
            {"fingerprint": "22222222222222222222222222222222", "name": "ServingVault"},
            {"fingerprint": "77777777777777777777777777777777", "name": "Birch"},
        ],
    });
    let now = texts::NOW as u64;
    let unnamed_q = v3_question(&rig, &text, now, Some(&no_target_entry));
    assert_eq!(
        unnamed_q,
        format!("Delete all synced copies of the saved password sudo for {V3_COMPUTER}?")
    );
    assert!(!unnamed_q.contains("ServingVault"));
    assert!(!unnamed_q.contains("Birch"));

    // Explicit display predicate refusal falls back to full id alone on approver.sign.
    let annotated = roster_for(json!("Bi\u{fff9}rch"));
    assert_eq!(
        v3_read(&rig, &text, now, Some(&annotated), refuse_fff9_test_char)
            .unwrap()
            .question(),
        format!("Delete all synced copies of the saved password sudo for {V3_COMPUTER}?")
    );
    assert_eq!(
        v3_question(&rig, &text, now, Some(&annotated)),
        "Delete all synced copies of the saved password sudo for Bi\u{fff9}rch?"
    );

    // Two computers sharing a display name get distinguishable name+id questions, and a
    // 64-char password name with a long label fits 200 characters with only label cut.
    let second_computer = "fed-computer:66666666666666666666666666666666";
    let two_named = json!({
        "self": {"name": "Oak"},
        "computers": [
            {"fingerprint": V3_COMPUTER_HEX, "machine_id": V3_TARGET_MACHINE, "name": "Birch"},
            {"fingerprint": "66666666666666666666666666666666", "machine_id": "cccccccccccccccccccccccccccccccc", "name": "Birch"},
        ],
    });
    let long_password = "s".repeat(64);
    let text_two = base_text(vec![v3_statement_bytes(
        &texts::request_id(2),
        &long_password,
        second_computer,
        &[v3_item(id_c1, 3)],
        expiry,
    )]);
    let q_one = v3_question(&rig, &text, now, Some(&two_named));
    let q_two = v3_question(&rig, &text_two, now, Some(&two_named));
    assert_eq!(
        q_one,
        format!("Delete all synced copies of the saved password sudo for Birch ({V3_COMPUTER})?")
    );
    assert_eq!(
        q_two,
        format!(
            "Delete all synced copies of the saved password {long_password} for Birch ({second_computer})?"
        )
    );
    assert_ne!(q_one, q_two);

    let long_label = format!("Birch {}", "L".repeat(150));
    let long_two = json!({
        "self": {"name": long_label},
        "computers": [{"fingerprint": V3_COMPUTER_HEX, "name": long_label}],
    });
    let long_text = base_text(vec![v3_statement_bytes(
        &texts::request_id(3),
        &long_password,
        V3_COMPUTER,
        &[v3_item(id_c1, 3)],
        expiry,
    )]);
    let long_q = v3_question(&rig, &long_text, now, Some(&long_two));
    assert_eq!(long_q.chars().count(), 200, "{long_q}");
    assert!(long_q.contains(&long_password));
    assert!(long_q.ends_with(&format!(" ({V3_COMPUTER})?")));
}

#[test]
fn approver_sign_v3_delete_elsewhere_strict_decode_and_mixed_refusals() {
    let rig = Rig::new("v3-signer-strict");
    let expiry = texts::NOW + 600_000;
    let base_text = |statements: Vec<Vec<u8>>| {
        v3_approval_text(
            &rig.fingerprint,
            statements,
            "delete",
            "none",
            texts::NOW,
            expiry,
        )
    };
    let id_a = "000000000000000000000000000000aa";
    let id_b = "000000000000000000000000000000bb";
    let base_items = vec![v3_item(id_a, 3), v3_item(id_b, 4)];
    let base_bytes = v3_statement_bytes(
        &texts::request_id(10),
        "sudo",
        V3_COMPUTER,
        &base_items,
        expiry,
    );

    let base_value: Value = serde_json::from_slice(&base_bytes).unwrap();
    let mut mutated_values: Vec<(&'static str, Value)> = Vec::new();
    let mut variant = |label: &'static str, f: &dyn Fn(&mut Value)| {
        let mut v = base_value.clone();
        f(&mut v);
        mutated_values.push((label, v));
    };
    variant("extra top member", &|v| v["extra"] = json!(1));
    variant("incarnation in secret", &|v| {
        v["secret"]["incarnation"] = json!("0123456789abcdef0123456789abcdef")
    });
    variant("asking member", &|v| {
        v["asking_member_id"] = json!(texts::OTHER_MEMBER)
    });
    variant("all_computers false", &|v| {
        v["all_computers"] = json!(false)
    });
    variant("wrong secret kind", &|v| {
        v["secret"]["kind"] = json!("agent_api_key")
    });
    variant("bad name", &|v| v["secret"]["name"] = json!("bad name"));
    variant("bare hex computer", &|v| {
        v["secret"]["computer"] = json!(V3_COMPUTER_HEX)
    });
    variant("uppercase hex computer", &|v| {
        v["secret"]["computer"] = json!(format!(
            "fed-computer:{}",
            "abcdef0123456789abcdef0123456789".to_uppercase()
        ))
    });
    variant("unsorted items", &|v| {
        v["items"] = json!([v3_item(id_b, 4), v3_item(id_a, 3)])
    });
    variant("duplicate item id", &|v| {
        v["items"] = json!([v3_item(id_a, 3), v3_item(id_a, 4)])
    });
    variant("zero version", &|v| v["items"] = json!([v3_item(id_a, 0)]));
    variant("empty items", &|v| v["items"] = json!([]));
    variant("wrong expiry member", &|v| {
        v["request_expires_at_ms"] = json!(expiry - 1)
    });

    let mut refused_texts: Vec<(&'static str, ApprovalText)> = Vec::new();
    for (label, value) in &mutated_values {
        let bytes = texts::jcs(value);
        refused_texts.push((*label, base_text(vec![bytes])));
    }

    refused_texts.push((
        "pretty json",
        base_text(vec![serde_json::to_vec_pretty(&base_value).unwrap()]),
    ));
    let raw = String::from_utf8(base_bytes.clone()).unwrap();
    let dup_secret_key = raw.replacen(
        "\"kind\":\"local_program\"",
        "\"kind\":\"local_program\",\"kind\":\"local_program\"",
        1,
    );
    assert_ne!(dup_secret_key, raw);
    refused_texts.push((
        "duplicate nested key",
        base_text(vec![dup_secret_key.into_bytes()]),
    ));
    let reversed_keys = format!(
        "{{\"v\":\"ck-secret-delete-statement/v3\",\"secret\":{},\"request_id\":{},\"request_expires_at_ms\":{},\"member_id\":{},\"items\":{},\"all_computers\":true}}",
        serde_json::to_string(&base_value["secret"]).unwrap(),
        serde_json::to_string(&base_value["request_id"]).unwrap(),
        expiry,
        serde_json::to_string(&base_value["member_id"]).unwrap(),
        serde_json::to_string(&base_value["items"]).unwrap(),
    );
    refused_texts.push((
        "unsorted outer keys",
        base_text(vec![reversed_keys.into_bytes()]),
    ));

    // Envelope-level mismatches over an otherwise valid v3 statement.
    refused_texts.push((
        "wrong envelope end",
        v3_approval_text(
            &rig.fingerprint,
            vec![base_bytes.clone()],
            "delete",
            "none",
            texts::NOW,
            expiry - 1,
        ),
    ));
    refused_texts.push((
        "hour duration matching end",
        v3_approval_text(
            &rig.fingerprint,
            vec![base_bytes.clone()],
            "delete",
            "hour",
            texts::NOW,
            texts::NOW + 3_600_000,
        ),
    ));
    refused_texts.push((
        "allow decision",
        v3_approval_text(
            &rig.fingerprint,
            vec![base_bytes.clone()],
            "allow",
            "none",
            texts::NOW,
            expiry,
        ),
    ));
    refused_texts.push((
        "wrong device fingerprint",
        with_envelope(base_text(vec![base_bytes.clone()]), |e| {
            e["device_fingerprint"] = json!("0".repeat(32));
        }),
    ));
    refused_texts.push((
        "extra member in envelope item",
        with_envelope(base_text(vec![base_bytes.clone()]), |e| {
            e["items"][0]["duration"] = json!("none");
        }),
    ));
    // Statement hash mismatches: wrong hash string and hash of other statement bytes.
    // Both hashes are valid 64-lowercase-hex strings and envelopes are canonical.
    refused_texts.push((
        "statement hash all zeros",
        with_envelope(base_text(vec![base_bytes.clone()]), |e| {
            e["items"][0]["statement_sha256"] = json!("0".repeat(64));
        }),
    ));
    let other_statement_hash =
        crate::store::sha256_hex_of_bytes(&texts::delete_statement(1, false));
    refused_texts.push((
        "statement hash of another statement",
        with_envelope(base_text(vec![base_bytes.clone()]), |e| {
            e["items"][0]["statement_sha256"] = json!(other_statement_hash);
        }),
    ));
    // Statement request_id differs from envelope item request_id while sha matches.
    let other_req_stmt = v3_statement_bytes(
        &texts::request_id(11),
        "sudo",
        V3_COMPUTER,
        &base_items,
        expiry,
    );
    refused_texts.push((
        "envelope item request_id mismatch",
        with_envelope(base_text(vec![other_req_stmt]), |e| {
            e["items"][0]["request_id"] = json!(texts::request_id(12));
        }),
    ));
    let mut with_payloads = base_text(vec![base_bytes.clone()]);
    with_payloads.payloads = Some(vec![b"extra".to_vec()]);
    refused_texts.push(("payloads beside v3", with_payloads));

    for (first_label, second_label, other) in [
        (
            "mixed v1 first",
            "mixed v1 second",
            texts::delete_statement(1, false),
        ),
        (
            "mixed v2 first",
            "mixed v2 second",
            texts::delete_statement(1, true),
        ),
        (
            "mixed second-v3 first",
            "mixed second-v3 second",
            v3_statement_bytes(
                &texts::request_id(13),
                "sudo",
                "fed-computer:66666666666666666666666666666666",
                &base_items,
                expiry,
            ),
        ),
    ] {
        refused_texts.push((
            first_label,
            base_text(vec![other.clone(), base_bytes.clone()]),
        ));
        refused_texts.push((second_label, base_text(vec![base_bytes.clone(), other])));
    }
    // v3 beside non-JSON garbage still refuses as multiple items, with matching envelope items.
    let garbage = b"not-json".to_vec();
    let mut garbage_env = with_envelope(base_text(vec![base_bytes.clone()]), |e| {
        e["items"] = json!([
            {"request_id": texts::request_id(10), "statement_sha256": crate::store::sha256_hex_of_bytes(&base_bytes)},
            {"request_id": texts::request_id(14), "statement_sha256": crate::store::sha256_hex_of_bytes(&garbage)},
        ]);
    });
    garbage_env.statements = vec![base_bytes.clone(), garbage];
    refused_texts.push(("v3 beside non-json", garbage_env));
    // v3 placed inside a permission-list text kind is never accepted.
    refused_texts.push((
        "v3 in signature-list kind",
        with_envelope(base_text(vec![base_bytes.clone()]), |e| {
            let items = e["items"].clone();
            *e = json!({"kind": "signature-list/v1", "v": "signature-list/v1", "items": items});
        }),
    ));

    let calls = std::cell::Cell::new(0);
    let counting_fonso = |_: &str| -> Option<String> {
        calls.set(calls.get() + 1);
        None
    };
    for (label, text) in &refused_texts {
        assert!(
            rig.store
                .read_approver_text(
                    &v3_reader(&rig.fingerprint, texts::NOW as u64, &counting_fonso),
                    text
                )
                .unwrap()
                .is_err(),
            "compatible reader must refuse {label}"
        );
        assert!(
            v3_read(&rig, text, texts::NOW as u64, None, allow_all_test_chars).is_err(),
            "v3 reader must refuse {label}"
        );
        assert!(
            v3_lookup(&rig, text, texts::NOW as u64).is_err(),
            "lookup probe must refuse {label} before any lookup"
        );
    }
    assert_eq!(
        calls.get(),
        0,
        "no name lookup callback runs before refusal"
    );
}

#[test]
fn approver_sign_v3_delete_elsewhere_cutoffs_and_v1_v2_unchanged() {
    let rig = Rig::new("v3-signer-cutoffs");
    let expiry = texts::NOW + 600_000;
    let items = vec![v3_item("000000000000000000000000000000aa", 1)];
    let stmt = |n: u8, exp: i64| {
        v3_statement_bytes(&texts::request_id(n), "sudo", V3_COMPUTER, &items, exp)
    };
    let text_at = |n: u8, exp: i64, issued: i64| {
        v3_approval_text(
            &rig.fingerprint,
            vec![stmt(n, exp)],
            "delete",
            "none",
            issued,
            exp,
        )
    };
    let no_fonso = |_: &str| None;

    // Cutoff set by the request's expiry (earlier than issue window end).
    let short_expiry = texts::NOW + 60_000;
    let short_text = text_at(20, short_expiry, texts::NOW);
    assert_eq!(
        v3_lookup(&rig, &short_text, (short_expiry - 1) as u64).unwrap(),
        Some((V3_COMPUTER.to_owned(), short_expiry))
    );
    assert!(v3_read(
        &rig,
        &short_text,
        (short_expiry - 1) as u64,
        None,
        allow_all_test_chars
    )
    .is_ok());
    assert!(v3_lookup(&rig, &short_text, short_expiry as u64).is_err());
    assert!(v3_read(
        &rig,
        &short_text,
        short_expiry as u64,
        None,
        allow_all_test_chars
    )
    .is_err());

    // Cutoff set by the envelope's issue window end (earlier than request expiry).
    let window_text = text_at(21, expiry, texts::NOW);
    let window_cutoff = texts::NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1;
    assert_eq!(
        v3_lookup(&rig, &window_text, (window_cutoff - 1) as u64).unwrap(),
        Some((V3_COMPUTER.to_owned(), window_cutoff))
    );
    assert!(v3_read(
        &rig,
        &window_text,
        (window_cutoff - 1) as u64,
        None,
        allow_all_test_chars
    )
    .is_ok());
    assert!(v3_lookup(&rig, &window_text, window_cutoff as u64).is_err());
    assert!(v3_read(
        &rig,
        &window_text,
        window_cutoff as u64,
        None,
        allow_all_test_chars
    )
    .is_err());

    // Issued too far in the future: statement expiry and envelope end still agree and
    // `now` is well before the cutoff, so only the future-issued check can refuse.
    let future_issued = texts::NOW + 200_000;
    let future_text = text_at(22, expiry, future_issued);
    let now = texts::NOW as u64;
    assert!(future_issued > texts::NOW + SECRET_ISSUE_SKEW_LIMIT_MS);
    assert!(future_issued < expiry);
    assert!(texts::NOW < expiry.min(future_issued + SECRET_ISSUE_SKEW_LIMIT_MS + 1));
    assert!(v3_lookup(&rig, &future_text, now).is_err());
    assert!(v3_read(&rig, &future_text, now, None, allow_all_test_chars).is_err());
    assert!(rig
        .store
        .read_approver_text(&v3_reader(&rig.fingerprint, now, &no_fonso), &future_text)
        .unwrap()
        .is_err());
    // Advancing only the clock to `issued` makes the same text signable, proving no
    // other check failed at `NOW`.
    assert_eq!(
        v3_lookup(&rig, &future_text, future_issued as u64).unwrap(),
        Some((
            V3_COMPUTER.to_owned(),
            expiry.min(future_issued + SECRET_ISSUE_SKEW_LIMIT_MS + 1),
        ))
    );
    assert!(v3_read(
        &rig,
        &future_text,
        future_issued as u64,
        None,
        allow_all_test_chars
    )
    .is_ok());

    // Issued at or after request expiry: refused at `now = expiry - 1` (earlier than the
    // cutoff and within clock skew), matching preview's `issued < expiry` rule.
    let before_expiry_ms = (expiry - 1) as u64;
    let label_roster = json!({
        "self": {"name": "Oak"},
        "computers": [{"fingerprint": V3_COMPUTER_HEX, "name": "Birch"}],
    });
    for issued in [expiry, expiry + 60_000] {
        assert!(issued <= (expiry - 1) + SECRET_ISSUE_SKEW_LIMIT_MS);
        let late_issued = text_at(23, expiry, issued);
        assert!(v3_lookup(&rig, &late_issued, before_expiry_ms).is_err());
        assert!(v3_read(
            &rig,
            &late_issued,
            before_expiry_ms,
            Some(&label_roster),
            allow_all_test_chars
        )
        .is_err());
        assert!(rig
            .store
            .read_approver_text(
                &v3_reader(&rig.fingerprint, before_expiry_ms, &no_fonso),
                &late_issued,
            )
            .unwrap()
            .is_err());
    }
    // One millisecond earlier (`issued = expiry - 1`) is still accepted at that clock.
    let edge_ok = text_at(24, expiry, expiry - 1);
    assert_eq!(
        v3_lookup(&rig, &edge_ok, before_expiry_ms).unwrap(),
        Some((V3_COMPUTER.to_owned(), expiry))
    );
    assert!(v3_read(
        &rig,
        &edge_ok,
        before_expiry_ms,
        Some(&label_roster),
        allow_all_test_chars
    )
    .is_ok());

    // v1 and v2 delete questions are unchanged and trigger no computer lookup.
    let roster = json!({
        "self": {"name": "Birch"},
        "computers": [{"fingerprint": "22222222222222222222222222222222", "name": "Birch"}],
    });
    for (everywhere, expected) in [
        (false, "Delete the secret hetzner."),
        (true, "Delete the secret hetzner on all your computers."),
    ] {
        let text = v3_approval_text(
            &rig.fingerprint,
            vec![texts::delete_statement(1, everywhere)],
            "delete",
            "none",
            texts::NOW,
            expiry,
        );
        assert_eq!(v3_lookup(&rig, &text, texts::NOW as u64).unwrap(), None);
        let plain = rig.read(&text).unwrap();
        let with_roster = v3_read(
            &rig,
            &text,
            texts::NOW as u64,
            Some(&roster),
            allow_all_test_chars,
        )
        .unwrap();
        assert_eq!(plain.question(), expected);
        assert_eq!(with_roster.question(), expected);
        assert_eq!(plain.confirmed(), with_roster.confirmed());
    }
}
