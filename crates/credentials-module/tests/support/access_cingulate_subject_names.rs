//! `grant.subject_names`: the display names beside a grant card's signed bytes, on every
//! path that files a card with bot or saved-key rows.

use super::*;
use credentials_core::{
    agent_policy::policy_sha256,
    fleet_record_guard::{with_fixed_ids, FleetRecordGuard},
    record::{CredentialKind, VaultRecord},
    store::{
        fleet_records::VerifiedHead, BotGrantProposalOutcome, GhManifestProposalInput,
        GhManifestSource, GhManifestVersion,
    },
    test_support::fleet_records::{bot_row, grant, grant_input, Decision},
};

#[path = "../fixtures/grant-subject-names-v1/check.rs"]
mod samples;

const NOW: i64 = 1_794_355_300_123;
const ONE: (&str, &str) = ("example-one-alfonso", "20418");
const TWO: (&str, &str) = ("example-two-alfonso", "20419");
const THREE: (&str, &str) = ("example-three-alfonso", "20420");
const AGENTS: [&str; 3] = ["agent_example_a", "agent_example_b", "agent_example_c"];
const SAVED_KEY: &str = "apikey:openai:example-team";
const SAVED_KEY_NAME: &str = "OpenAI (example-team)";
const GRANTS: &str = "grant-payload-v2/v1";
const NAMES: &str = "grant-subject-names/v1";

/// Fix the filing clock on this thread, and restore it when dropped.
pub(super) struct FixedClock(Option<i64>);

impl FixedClock {
    pub(super) fn at(now: i64) -> Self {
        Self(crate::secret_phone::APPROVAL_TEST_CLOCK_MS.replace(Some(now)))
    }
}

impl Drop for FixedClock {
    fn drop(&mut self) {
        crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(self.0);
    }
}

fn seed_app(f: &Fixture, (slug, app_id): (&str, &str), agent: Option<&str>) {
    let id = format!("github_app:{slug}");
    let record = VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![8; 32], None);
    f.rig.store.create(&id, &record).unwrap();
    f.rig
        .db()
        .execute(
            "UPDATE credentials SET github_app_id = ?2, github_app_slug = ?3,
                    github_app_agent = ?4,
                    github_app_created_at_ms = CASE WHEN ?4 IS NOT NULL THEN 0 END
              WHERE credential_id = ?1",
            rusqlite::params![id, app_id, slug, agent],
        )
        .unwrap();
}

/// A frozen migration with two rows for the first bot and one for each of the others.
async fn migration_fixture() -> Fixture {
    let f = Fixture::new().await;
    assert!(f
        .rig
        .admin
        .attach_phone_requests(f.rig.routes.phone_requests().clone()));
    for (app, agent) in [ONE, TWO, THREE].into_iter().zip(AGENTS) {
        seed_app(&f, app, Some(agent));
    }
    let id = format!("{:032x}", 1);
    let mut input = grant_input(id.clone(), MIGRATION_MACHINE);
    // The migration card asks the person to keep what the bots can already do.
    input.decision = Decision::KeepExisting;
    input.rows = [
        (AGENTS[0], ONE.1, "example-org/demo"),
        (AGENTS[0], ONE.1, "example-org/site"),
        (AGENTS[1], TWO.1, "example-org/tools"),
        (AGENTS[2], THREE.1, "example-org/docs"),
    ]
    .map(|(agent, app_id, repository)| bot_row(agent, app_id, repository))
    .into();
    let until = NOW + MIGRATION_DELIVERY_WINDOW_MS;
    let (record, payload) = grant(input, MIGRATION_FLEET, NOW as u64, until as u64);
    f.rig
        .db()
        .execute(
            "INSERT INTO agent_policy_migration
             (singleton, phase, policy_version, policy_sha256, grant_id, record_bytes,
              payload_bytes, deliver_until_ms, filing, card_state, frozen_at_ms)
             VALUES (1, 'frozen', 1, ?1, ?2, ?3, ?4, ?5, 'pending', 'none', ?6)",
            rusqlite::params![
                "a".repeat(64),
                id,
                record.canonical_bytes().unwrap(),
                payload,
                until,
                NOW
            ],
        )
        .unwrap();
    // A reply without a card id leaves the filing unknown, so every start files again.
    f.answer(FILINGS, Reply::Ok(json!({})));
    f.answer(ANSWERS, page(0, vec![]));
    f
}

/// Start or retry the migration on the admin route and return the card it filed.
async fn file_migration(f: &Fixture, capabilities: &[&str]) -> Value {
    let _clock = FixedClock::at(NOW);
    f.stand
        .set_catalog_modules(fleet_agent_catalog(capabilities));
    let before = f.requests(FILINGS).len();
    let op = json!({"op":"admin.agent_policy_migrate_start","v":2});
    let params = f.rig.signed_admin_params(&op).await;
    let response = wait_for_signal(f.rig.request("admin.op", params)).await;
    assert_eq!(
        response.header.ty,
        subc_protocol::FrameType::Response,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    last_filing(f, before)
}

fn last_filing(f: &Fixture, before: usize) -> Value {
    let mut filed = f.requests(FILINGS);
    assert_eq!(filed.len(), before + 1, "one card is filed");
    filed.pop().unwrap()
}

/// What the filing sent as names, and the filing without them.
fn split_names(mut filed: Value) -> (Option<Value>, Value) {
    let names = filed["grant"]
        .as_object_mut()
        .unwrap()
        .remove("subject_names");
    (names, filed)
}

#[tokio::test]
async fn migration_card_names_each_bot_once_beside_unchanged_bytes() {
    let f = migration_fixture().await;
    let plain = file_migration(&f, &[GRANTS]).await;
    let (record, payload): (Vec<u8>, Vec<u8>) = f
        .rig
        .db()
        .query_row(
            "SELECT record_bytes, payload_bytes FROM agent_policy_migration",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        plain,
        json!({"kind":"grant", "dedup_key":format!("{:032x}", 1), "grant":{
            "record_b64url":BASE64_URL_SAFE_NO_PAD.encode(record),
            "payload_b64url":BASE64_URL_SAFE_NO_PAD.encode(payload),
        }})
    );

    let named = file_migration(&f, &[GRANTS, NAMES]).await;
    samples::pin("migration-consent-request", &named);
    assert_eq!(
        file_migration(&f, &[GRANTS, NAMES]).await,
        named,
        "the same state again"
    );
    let (names, rest) = split_names(named);
    assert_eq!(
        names.unwrap(),
        json!({
            "github_app:20418":ONE.0, "github_app:20419":TWO.0, "github_app:20420":THREE.0,
        })
    );
    assert_eq!(rest, plain);
}

#[tokio::test]
async fn migration_card_is_filed_without_names_when_one_bot_has_none() {
    for (case, spoil) in [
        (
            "no active App",
            "UPDATE credentials SET state = 'retired' WHERE github_app_id = '20419'",
        ),
        (
            "two active Apps",
            "UPDATE credentials SET github_app_id = '20419' WHERE github_app_id = '20420'",
        ),
        (
            "malformed slug",
            "UPDATE credentials SET credential_id = 'github_app:bad name',
                    github_app_slug = 'bad name' WHERE github_app_id = '20419'",
        ),
    ] {
        let f = migration_fixture().await;
        let plain = file_migration(&f, &[GRANTS]).await;
        let db = f.rig.db();
        db.pragma_update(None, "foreign_keys", false).unwrap();
        assert_eq!(db.execute(spoil, []).unwrap(), 1);
        assert_eq!(file_migration(&f, &[GRANTS, NAMES]).await, plain, "{case}");
    }
}

/// A pending proposal of the first bot for one new repository.
async fn proposal_fixture() -> (Fixture, BotGrantProposal) {
    let f = Fixture::new().await;
    seed_app(&f, ONE, Some(AGENTS[0]));
    let store = &f.rig.store;
    store
        .put_legacy_manifest_root_for_tests(
            &VaultRecord::new_static(CredentialKind::SigningKey, "test", b"root".to_vec(), None),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    store
        .set_federation_self_member_audited(
            MIGRATION_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let manifest = include_bytes!("../../../credentials-core/tests/fixtures/gh-manifest-v28.json");
    store
        .store_gh_manifest(
            &GhManifestVersion {
                version: 28,
                manifest_bytes: manifest,
                manifest_sha256: &policy_sha256(manifest),
                key_id: "0123456789abcdef",
                signature: &[7; 64],
                signed_at_ms: NOW,
                source: GhManifestSource::Import,
                approval_audit_seq: None,
            },
            AuditCtx::admin(AuditOp::GhManifestStore),
        )
        .unwrap();
    store
        .set_manifest_one_tap_audited(true, AuditCtx::admin(AuditOp::GhManifestOneTapSet))
        .unwrap();
    f.rig
        .db()
        .execute(
            "INSERT INTO settings (name,value,updated_at_ms) VALUES ('fleet.current',?1,0)",
            [MIGRATION_FLEET],
        )
        .unwrap();
    store.set_authorization_mode_for_test("grants").unwrap();
    let input = GhManifestProposalInput {
        agent_id: AGENTS[0].into(),
        app_id: ONE.1.parse().unwrap(),
        app_slug: ONE.0.into(),
        repo: "example-org/new-repo".into(),
        installation_permissions: Default::default(),
    };
    let BotGrantProposalOutcome::Pending(proposal) = store
        .propose_bot_grant(&input, Some(MIGRATION_MACHINE), || true, || NOW)
        .unwrap()
    else {
        panic!("expected a pending proposal");
    };
    f.answer(FILINGS, Reply::Ok(json!({})));
    f.answer(ANSWERS, page(0, vec![]));
    (f, proposal)
}

async fn file_proposal(
    f: &Fixture,
    proposal: &mut BotGrantProposal,
    capabilities: &[&str],
) -> Value {
    let _clock = FixedClock::at(NOW);
    f.stand
        .set_catalog_modules(fleet_agent_catalog(capabilities));
    let before = f.requests(FILINGS).len();
    wait_for_signal(file_bot_grant_proposal(
        &f.rig.store,
        &f.client(),
        f.rig.routes.phone_requests(),
        proposal,
        Instant::now() + CALL_TIMEOUT,
    ))
    .await
    .unwrap();
    last_filing(f, before)
}

/// Replace the proposal's random grant id, and the payload digest that covers it.
fn with_fixed_grant_id(filed: &Value, id: &str) -> Value {
    let fixed = "0".repeat(32);
    let text = |field: &str| {
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(filed["grant"][field].as_str().unwrap())
            .unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let payload = text("payload_b64url");
    let fixed_payload = payload.replace(id, &fixed);
    let record = text("record_b64url").replace(id, &fixed).replace(
        &policy_sha256(payload.as_bytes()),
        &policy_sha256(fixed_payload.as_bytes()),
    );
    let mut sample = filed.clone();
    sample["dedup_key"] = json!(fixed);
    sample["grant"]["payload_b64url"] = json!(BASE64_URL_SAFE_NO_PAD.encode(fixed_payload));
    sample["grant"]["record_b64url"] = json!(BASE64_URL_SAFE_NO_PAD.encode(record));
    sample
}

#[tokio::test]
async fn proposal_card_names_its_bot_only_when_approvals_accepts_names() {
    let (f, mut proposal) = proposal_fixture().await;
    let plain = file_proposal(&f, &mut proposal, &[GRANTS]).await;
    assert_eq!(
        plain,
        json!({"kind":"grant", "dedup_key":proposal.grant_id, "grant":{
            "record_b64url":plain["grant"]["record_b64url"],
            "payload_b64url":plain["grant"]["payload_b64url"],
        }})
    );
    let named = file_proposal(&f, &mut proposal, &[GRANTS, NAMES]).await;
    samples::pin(
        "proposal-consent-request",
        &with_fixed_grant_id(&named, &proposal.grant_id),
    );
    let (names, rest) = split_names(named);
    assert_eq!(names.unwrap(), json!({"github_app:20418":ONE.0}));
    assert_eq!(rest, plain);
}

/// A committed secrets switch with six permissions: one agent and four automations using
/// a secret, and one automation using a saved key.
async fn switch_fixture() -> (Fixture, String) {
    let f = Fixture::new().await;
    seed_review_key(&f);
    let provider = credentials_core::catalog::PROVIDER_CATALOG
        .api_key_provider("openai")
        .unwrap();
    let key = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "test",
        b"fixture-saved-key".to_vec(),
        None,
    );
    f.rig.store.create(SAVED_KEY, &key).unwrap();
    let (incarnation, fingerprint) = f
        .rig
        .store
        .with_fleet_record_transaction(|tx| tx.test_saved_key_pin(SAVED_KEY))
        .unwrap()
        .unwrap();
    let db = f.rig.db();
    db.execute(
        "INSERT INTO settings (name,value,updated_at_ms) VALUES ('fleet.current',?1,0)",
        [MIGRATION_FLEET],
    )
    .unwrap();
    db.execute(
        "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
             scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
             envelope_sha256, agent_id)
         SELECT 'grant-agent', name, incarnation, 'reserved:prefrontal', 'head', 'H', 'scope',
                'permanent', 0, 1, 'hash', ?1 FROM agent_secrets WHERE name = 'review-key'",
        [AGENTS[0]],
    )
    .unwrap();
    for (n, methods) in [
        r#"["GET"]"#,
        r#"["GET"]"#,
        r#"["GET","POST"]"#,
        r#"["POST"]"#,
    ]
    .iter()
    .enumerate()
    {
        db.execute(
            "INSERT INTO secret_flow_grants (grant_id, secret_name, incarnation, flow_id,
                 flow_version, flow_code_hash, flow_install_id, methods, granted_at_ms,
                 envelope_sha256)
             SELECT ?1, name, incarnation, ?2, 1, ?3, ?4, ?5, 1, 'hash'
               FROM agent_secrets WHERE name = 'review-key'",
            rusqlite::params![
                format!("grant-flow-{n}"),
                format!("example-flow-{n}"),
                format!("{n}").repeat(64),
                format!("install-example-{n}"),
                methods
            ],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO flow_entry_grants (grant_id, provider, name, flow_id, flow_version,
             flow_code_hash, flow_install_id, credential_id, incarnation, fingerprint, host,
             location, path_prefix, methods, granted_at_ms, envelope_sha256)
         VALUES ('grant-saved-key', ?1, 'EXAMPLE_KEY', 'example-flow-4', 1, ?2,
                 'install-example-4', ?3, ?4, ?5, ?6, 'authorization_bearer', '/v1',
                 '[\"POST\"]', 1, 'hash')",
        rusqlite::params![
            provider.key,
            "4".repeat(64),
            SAVED_KEY,
            incarnation,
            fingerprint,
            provider.hosts[0]
        ],
    )
    .unwrap();

    let guard = FleetRecordGuard::new(SAMPLE_MACHINE.into());
    let heads = [VerifiedHead {
        agent_id: AGENTS[0].into(),
        display_name: "Example".into(),
    }];
    let run = with_fixed_ids(0x100, || {
        guard.prepare_secret_switch(&f.rig.store, NOW, &heads)
    })
    .unwrap()
    .unwrap();
    assert_eq!(run.unmappable().collect::<Vec<_>>(), []);
    guard
        .commit_secret_switch(&f.rig.store, &run.run_id, NOW as u64)
        .unwrap()
        .unwrap();
    f.answer(FILINGS, card_reply("switch-card"));
    f.answer(ANSWERS, page(0, vec![]));
    (f, run.run_id)
}

async fn file_switch(f: &Fixture, capabilities: &[&str]) -> Value {
    let _clock = FixedClock::at(NOW);
    f.stand
        .set_catalog_modules(fleet_agent_catalog(capabilities));
    fleet_agent_card_pass(f, &mut Some(0)).await;
    last_filing(f, 0)
}

const SWITCH: [&str; 3] = ["grant-card-alternatives/v1", "grant-card-batch/v1", NAMES];

fn stored_switch_card(f: &Fixture, run: &str) -> Value {
    let body: Vec<u8> = f
        .rig
        .db()
        .query_row(
            "SELECT card_request FROM secret_switch_runs WHERE run_id = ?1",
            [run],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn switch_batch_names_its_saved_key_beside_the_records() {
    let (f, run) = switch_fixture().await;
    let stored = stored_switch_card(&f, &run);
    let named = file_switch(&f, &SWITCH).await;
    samples::pin("secrets-switch-consent-request", &named);
    assert_eq!(stored_switch_card(&f, &run), stored);
    let (names, rest) = split_names(named);
    assert_eq!(
        names.unwrap(),
        json!({format!("credential:{SAVED_KEY}"):SAVED_KEY_NAME})
    );
    assert_eq!(rest, stored);

    let kinds: Vec<_> = rest["grant"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let row = &decoded_card_field(&entry["payload_b64url"])["rows"][0];
            let kind = |member: &str| row[member]["kind"].as_str().unwrap().to_owned();
            (kind("holder"), kind("subject"))
        })
        .collect();
    let row = |holder: &str, subject: &str| (holder.to_owned(), subject.to_owned());
    let mut expected = vec![row("agent", "secret")];
    expected.extend(vec![row("flow", "secret"); 4]);
    expected.push(row("flow", "credential"));
    assert_eq!(kinds, expected);
}

#[tokio::test]
async fn switch_batch_is_filed_without_names_when_not_accepted_or_the_key_cannot_be_opened() {
    let (f, run) = switch_fixture().await;
    let plain = stored_switch_card(&f, &run);
    assert_eq!(file_switch(&f, &SWITCH[..2]).await, plain);

    let (f, run) = switch_fixture().await;
    let plain = stored_switch_card(&f, &run);
    f.rig
        .db()
        .execute(
            "UPDATE credentials SET envelope = x'00' WHERE credential_id = ?1",
            [SAVED_KEY],
        )
        .unwrap();
    assert_eq!(file_switch(&f, &SWITCH).await, plain);
}

fn card_entry(subjects: &[(&str, &str)]) -> Value {
    let rows: Vec<_> = subjects
        .iter()
        .map(|(kind, id)| json!({"subject":{"kind":kind,"id":id}}))
        .collect();
    json!({"record_b64url":"", "payload_b64url":
        BASE64_URL_SAFE_NO_PAD.encode(json!({"rows":rows}).to_string())})
}

#[tokio::test]
async fn subject_names_cover_exactly_the_named_rows_or_nothing_and_write_nothing() {
    let f = Fixture::new().await;
    seed_app(&f, ONE, None);
    seed_app(&f, TWO, None);
    // `OpenAI (` and `)` take nine of the 64 characters a name may have.
    let longest = format!("apikey:openai:{}", "k".repeat(55));
    let too_long = format!("{longest}k");
    for id in [SAVED_KEY, &longest, &too_long, "apikey:zai"] {
        let key =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"fixture".to_vec(), None);
        f.rig.store.create(id, &key).unwrap();
    }
    let before = secret_switch::dump(&f);
    let names = |grant: &Value| {
        subject_names(&f.rig.store, grant)
            .unwrap()
            .map(|n| json!(n))
    };

    let bot = ("bot", "github_app:20418");
    let key_id = format!("credential:{SAVED_KEY}");
    let key = ("credential", key_id.as_str());
    let secret = ("secret", "github_app:20419");
    let batch = |entries: &[Value]| json!({"records":entries});
    let both = json!({"github_app:20418":ONE.0, key_id.as_str():SAVED_KEY_NAME});
    assert_eq!(
        names(&batch(&[
            card_entry(&[bot, bot, secret]),
            card_entry(&[key, key])
        ])),
        Some(both),
        "one entry for each bot and saved key, across all records, and none for a secret"
    );
    assert_eq!(names(&card_entry(&[secret])), None);

    let missing = card_entry(&[("bot", "github_app:7")]);
    let absent = card_entry(&[("credential", "credential:apikey:absent")]);
    for unnamed in [&missing, &absent] {
        assert_eq!(names(unnamed), None);
        let entries = [card_entry(&[bot]), card_entry(&[key]), unnamed.clone()];
        assert_eq!(names(&batch(&entries)), None);
    }

    let mut alternatives = card_entry(&[bot]);
    alternatives["alternatives"] = json!([card_entry(&[bot])]);
    assert_eq!(names(&alternatives), None);

    let long = |id: &str| names(&card_entry(&[("credential", &format!("credential:{id}"))]));
    let name = &long(&longest).unwrap()[format!("credential:{longest}")];
    assert_eq!(name.as_str().unwrap().chars().count(), 64);
    assert_eq!(long(&too_long), None);

    assert_eq!(
        secret_switch::dump(&f),
        before,
        "a name lookup writes nothing"
    );
}

#[tokio::test]
async fn a_saved_keys_name_is_the_one_connectors_list_shows() {
    let f = Fixture::new().await;
    for id in [SAVED_KEY, "apikey:openai", "apikey:example-unknown"] {
        let key =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"fixture".to_vec(), None);
        f.rig.store.create(id, &key).unwrap();
        let (listed, _) = crate::connectors::list(&f.rig.store, 0).unwrap();
        let row = listed["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap()
            .clone();
        let name = row["name"].as_str().unwrap();
        let expected = match row["label"].as_str() {
            Some(label) => format!("{name} ({label})"),
            None => name.to_owned(),
        };
        assert_eq!(
            crate::connectors::saved_key_text(&f.rig.store, id).unwrap(),
            Some(expected)
        );
    }
}
