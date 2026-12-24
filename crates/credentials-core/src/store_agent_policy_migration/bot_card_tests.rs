use super::*;
use crate::store::{
    BotGrantList, BotGrantListInput, BotGrantRepositoryStatus as Status, InstallationRepository,
};

const NOW_MS: i64 = NOW as i64;

fn list(
    store: &EncryptedStore,
    binding: &Binding,
    app_id: i64,
    repos: &[&str],
) -> Result<BotGrantList, ProposalError> {
    let input = BotGrantListInput {
        agent_id: binding.agent.clone(),
        app_id,
        app_slug: binding.identity.strip_prefix("github_app:").unwrap().into(),
        repos: repos
            .iter()
            .map(|&repo| (repo.into(), InstallationRepository::Usable))
            .collect(),
        installation_permissions: BTreeMap::new(),
    };
    store.propose_bot_grants(&input, Some(MACHINE), || true, || NOW_MS)
}

fn propose_repo(store: &EncryptedStore, binding: &Binding, repo: &str) -> BotGrantProposal {
    let mut input = input(binding, 100);
    input.repo = repo.into();
    pending(store, &input, NOW_MS)
}

fn file(store: &EncryptedStore, grant_id: &str, card_id: &str) {
    store
        .claim_bot_grant_filing(grant_id, || NOW_MS)
        .unwrap()
        .unwrap();
    store
        .record_bot_grant_filing(grant_id, MigrationFilingOutcome::Filed(card_id), || NOW_MS)
        .unwrap();
}

fn answer(store: &EncryptedStore, card_id: &str, declined: bool) {
    let since = store.access_answers_cursor().unwrap();
    let answers = [MigrationCardAnswer::Answered {
        card_id,
        grant_id: None,
        declined,
    }];
    store
        .apply_consent_answers_page(since, since + 1, true, &[], &answers, || NOW_MS)
        .unwrap();
}

fn repos(store: &EncryptedStore, grant_id: &str) -> Vec<String> {
    store
        .with_raw_conn(|conn| {
            conn.prepare(
                "SELECT repo FROM bot_grant_proposal_repos WHERE grant_id = ?1 ORDER BY repo",
            )?
            .query_map([grant_id], |row| row.get(0))?
            .collect()
        })
        .unwrap()
}

fn owed(store: &EncryptedStore) -> Vec<(String, Option<String>)> {
    store
        .bot_card_withdrawals(NOW_MS)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.grant_id, entry.card_id))
        .collect()
}

/// What the grant library says when it encodes a card for this one repository.
fn library_encodes(repo: &str) -> bool {
    use cingulate_grant::{
        GrantInput, Holder, Resource, ResourceKind, RowInput, Subject, SubjectKind,
    };
    let row = RowInput {
        holder: Holder::Agent {
            agent_id: "agent_0000000000000001".into(),
            workers: None,
        },
        subject: Subject {
            kind: SubjectKind::Bot,
            id: "github_app:100".into(),
            destination: None,
        },
        resource: Some(Resource {
            kind: ResourceKind::Repository,
            key: format!("github:{repo}"),
            label: "example".into(),
        }),
        actions: Vec::new(),
        methods: None,
        groups: DEFAULT_GITHUB_VOCABULARY
            .migration_groups()
            .map(|group| group.grant_group())
            .collect(),
    };
    let encoded = GrantPayload::encode(
        GrantInput {
            grant_id: "0".repeat(32),
            issuer: "claustrum".into(),
            decision: Decision::Use,
            rows: vec![row],
            computers: vec![MACHINE.into()],
            expires_at_ms: None,
            replaces: Vec::new(),
        },
        NOW_MS,
    );
    match encoded {
        Ok(_) => true,
        Err(refusal) => {
            assert_eq!(refusal.field, "rows[0].resource.key", "{repo}");
            false
        }
    }
}

/// GitHub gives company-managed users names like `anna_acme`. Whether a card can name them
/// depends on the version of the grant library, so the library supplies the expected answer.
#[tokio::test]
async fn the_library_decides_which_repositories_a_card_can_name() {
    let (_dir, store) = taxonomy_tests::rig("bot-card-names", 94);
    let (policy, _) = switched(&store).await;
    let bot = &policy.bindings[0];
    let longest = format!("{}/{}", "o".repeat(39), "r".repeat(100));
    let too_long = format!("{}/tools", "o".repeat(40));
    let names = [
        "anna_acme/tools",
        "example-org/.git_hub",
        "example.org/tools",
        &longest,
        &too_long,
    ];
    assert!(library_encodes(&longest));
    // Since cingulate-grant 0.4.1.
    assert!(library_encodes("anna_acme/tools"));
    assert!(!library_encodes("example.org/tools"));
    let on_card: Vec<_> = names
        .into_iter()
        .filter(|name| library_encodes(name))
        .collect();

    let reply = list(&store, bot, 100, &names).unwrap();
    for (name, status) in names.iter().zip(&reply.repos) {
        let expected = if on_card.contains(name) {
            Status::Pending
        } else {
            Status::Unsupported
        };
        assert_eq!(*status, expected, "{name}");
    }
    let card = reply.card.unwrap();
    let mut asked = repos(&store, &card.grant_id);
    asked.sort_by_key(|repo| names.iter().position(|name| name == repo));
    assert_eq!(asked, on_card);

    // The old operation refuses the same names and leaves the open card alone.
    for name in names {
        let mut request = input(bot, 100);
        request.repo = name.into();
        match propose(&store, &request, NOW_MS) {
            Ok(BotGrantProposalOutcome::Pending(open)) if on_card.contains(&name) => {
                assert_eq!(open.grant_id, card.grant_id);
            }
            Err(ProposalError::RepositoryUnsupported) if !on_card.contains(&name) => {}
            other => panic!("{name}: {other:?}"),
        }
    }
    assert_eq!(status(&store, &card.grant_id).0, "pending");
}

#[tokio::test]
async fn the_old_operation_joins_the_open_card_and_never_drops_a_repository() {
    let (_dir, store) = taxonomy_tests::rig("bot-card-join", 91);
    let (policy, _) = switched(&store).await;
    let bot = &policy.bindings[0];
    let first = propose_repo(&store, bot, "example-org/one");
    file(&store, &first.grant_id, "card-1");

    let joined = propose_repo(&store, bot, "Example-Org/Two");
    assert_ne!(joined.grant_id, first.grant_id);
    assert_eq!(joined.ended_grant_ids, [first.grant_id.as_str()]);
    assert_eq!(
        repos(&store, &joined.grant_id),
        ["example-org/one", "example-org/two"]
    );
    assert_eq!(status(&store, &first.grant_id).0, "withdrawn");
    assert_eq!(
        owed(&store),
        [(first.grant_id.clone(), Some("card-1".into()))]
    );
    for repo in ["example-org/one", "example-org/two"] {
        assert_eq!(propose_repo(&store, bot, repo).grant_id, joined.grant_id);
    }

    // Its replies have no `declined`, so it asks again, and it doesn't clear the list.
    file(&store, &joined.grant_id, "card-2");
    answer(&store, "card-2", true);
    let again = propose_repo(&store, bot, "example-org/one");
    assert_eq!(repos(&store, &again.grant_id), ["example-org/one"]);
    let reply = list(&store, bot, 100, &["example-org/one", "example-org/two"]).unwrap();
    assert_eq!(reply.repos, [Status::Declined; 2]);
    assert!(reply.card.is_none());

    // An answered card stays as it is, and so does a full one.
    let asked = list(&store, bot, 100, &["example-org/three"]).unwrap();
    let asked = asked.card.unwrap();
    file(&store, &asked.grant_id, "card-3");
    answer(&store, "card-3", false);
    assert_eq!(
        propose_repo(&store, bot, "example-org/four").grant_id,
        asked.grant_id
    );
    assert_eq!(repos(&store, &asked.grant_id), ["example-org/three"]);

    let (_dir, store) = taxonomy_tests::rig("bot-card-full", 92);
    let (policy, _) = switched(&store).await;
    let bot = &policy.bindings[0];
    let names: Vec<String> = (0..64).map(|n| format!("example-org/{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let full = list(&store, bot, 100, &names[..63]).unwrap().card.unwrap();
    let joined = propose_repo(&store, bot, names[63]);
    assert_ne!(joined.grant_id, full.grant_id);
    assert_eq!(repos(&store, &joined.grant_id).len(), 64);
    let refused = propose_repo(&store, bot, "example-org/one-more");
    assert_eq!(refused.grant_id, joined.grant_id);
}

#[tokio::test]
async fn the_old_operation_offers_test_runs_only_with_the_installations_permission() {
    let (_dir, store) = taxonomy_tests::rig("bot-card-old-groups", 97);
    let (policy, _) = switched(&store).await;
    for (binding, actions, groups) in [
        (&policy.bindings[0], "read", 3),
        (&policy.bindings[1], "write", 5),
    ] {
        let app_id = if groups == 3 { 100 } else { 101 };
        let mut request = input(binding, app_id);
        request.repo = format!("example-org/{actions}");
        request.installation_permissions = BTreeMap::from([("actions".into(), actions.into())]);
        let card = pending(&store, &request, NOW_MS);
        let filing = store
            .claim_bot_grant_filing(&card.grant_id, || NOW_MS)
            .unwrap()
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&filing.payload_bytes).unwrap();
        assert_eq!(
            payload["rows"][0]["groups"].as_array().unwrap().len(),
            groups
        );
    }
}

#[tokio::test]
async fn the_database_allows_one_open_card_for_a_bot() {
    let (_dir, store) = taxonomy_tests::rig("bot-card-one-open", 93);
    let (policy, _) = switched(&store).await;
    let bot = &policy.bindings[0];
    let first = propose_repo(&store, bot, "example-org/one");
    let copy = "INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug,
            grant_id, record_bytes, payload_bytes, deliver_until_ms, filing, card_state, state)
         SELECT 'copy-' || ?1, agent_id, app_id, app_slug, 'copy-' || ?1, record_bytes,
            payload_bytes, deliver_until_ms, 'pending', 'none', ?1 FROM bot_grant_proposals
         WHERE grant_id = ?2";
    store
        .with_raw_conn(|conn| {
            for (state, allowed) in [("pending", false), ("filed", false), ("withdrawn", true)] {
                let result = conn.execute(copy, params![state, first.grant_id]);
                assert_eq!(result.is_ok(), allowed, "{state}");
            }
            conn.execute(
                "UPDATE bot_grant_proposals SET state = 'withdrawn' WHERE grant_id = ?1",
                [&first.grant_id],
            )?;
            // A card that was taken back never opens again, but its approval may arrive.
            for (state, allowed) in [("pending", false), ("filed", false), ("applied", true)] {
                let result = conn.execute(
                    "UPDATE bot_grant_proposals SET state = ?1 WHERE grant_id = ?2",
                    params![state, first.grant_id],
                );
                assert_eq!(result.is_ok(), allowed, "{state}");
            }
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn a_filing_reply_after_the_replacement_names_the_card_to_take_back() {
    for (outcome, left) in [
        (
            MigrationFilingOutcome::Filed("late-card"),
            Some(Some("late-card".to_owned())),
        ),
        (MigrationFilingOutcome::Unknown, Some(None)),
        (MigrationFilingOutcome::Failed, None),
    ] {
        let (_dir, store) = taxonomy_tests::rig("bot-card-late-reply", 94);
        let (policy, _) = switched(&store).await;
        let bot = &policy.bindings[0];
        let old = propose_repo(&store, bot, "example-org/one");
        store
            .claim_bot_grant_filing(&old.grant_id, || NOW_MS)
            .unwrap()
            .unwrap();
        let new = list(&store, bot, 100, &["example-org/two"]).unwrap();
        assert_eq!(new.ended_grant_ids, [old.grant_id.as_str()]);
        assert_eq!(owed(&store), [(old.grant_id.clone(), None)]);
        assert!(store
            .lost_bot_card(&old.grant_id, NOW_MS)
            .unwrap()
            .is_some());

        store
            .record_bot_grant_filing(&old.grant_id, outcome, || NOW_MS)
            .unwrap();
        let expected: Vec<_> = left
            .into_iter()
            .map(|card_id| (old.grant_id.clone(), card_id))
            .collect();
        assert_eq!(owed(&store), expected);
        assert_eq!(status(&store, &old.grant_id).0, "withdrawn");
    }

    // A card that was never sent has nothing to take back.
    let (_dir, store) = taxonomy_tests::rig("bot-card-unsent", 95);
    let (policy, _) = switched(&store).await;
    let bot = &policy.bindings[0];
    let old = propose_repo(&store, bot, "example-org/one");
    assert!(list(&store, bot, 100, &[]).unwrap().card.is_none());
    assert_eq!(owed(&store), []);
    assert!(store
        .claim_bot_grant_filing(&old.grant_id, || NOW_MS)
        .unwrap()
        .is_none());
}

/// One row of the schema before one card for each bot: its state, filing and card.
struct OldRow {
    id: &'static str,
    app_id: i64,
    repo: &'static str,
    until: i64,
    state: &'static str,
    attempted: bool,
    card: Option<&'static str>,
    card_state: &'static str,
}

fn old_store(label: &str, rows: &[OldRow]) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (dir, sqlite) = taxonomy_tests::sqlite(label, 96);
    crate::store::migrate_through_for_test(&sqlite, 82).unwrap();
    sqlite
        .with_conn(|conn| {
            for row in rows {
                conn.execute(
                    "INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug, repo,
                        grant_id, record_bytes, payload_bytes, deliver_until_ms, filing,
                        last_attempt_ms, card_id, card_state, state)
                     VALUES ('p-' || ?1, printf('agent_%016d', ?2), ?2, 'app-' || ?2, ?3, ?1, X'01', X'02', ?4,
                        CASE WHEN ?6 IS NULL THEN 'unknown' ELSE 'filed' END, ?5, ?6, ?7, ?8)",
                    params![
                        row.id,
                        row.app_id,
                        row.repo,
                        row.until,
                        row.attempted.then_some(NOW_MS),
                        row.card,
                        row.card_state,
                        row.state
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([96; 32])).unwrap();
    (dir, store)
}

#[test]
fn step_83_carries_every_row_over_and_leaves_one_open_card_for_each_bot() {
    let row = |id, app_id, repo, until, state, card, card_state| OldRow {
        id,
        app_id,
        repo,
        until: NOW_MS + until,
        state,
        attempted: true,
        card,
        card_state,
    };
    let rows = [
        row("open-1", 1, "org/a", 10, "filed", Some("card-1"), "open"),
        row(
            "open-2",
            1,
            "org/b",
            20,
            "filed",
            Some("card-2"),
            "answered",
        ),
        row("open-3", 1, "org/c", 30, "pending", None, "none"),
        OldRow {
            attempted: false,
            ..row("open-4", 1, "org/d", 40, "pending", None, "none")
        },
        row("open-5", 1, "org/e", 50, "filed", Some("card-5"), "open"),
        row("alone", 2, "org/f", 10, "filed", Some("card-6"), "open"),
        row(
            "applied",
            3,
            "org/g",
            10,
            "applied",
            Some("card-7"),
            "answered",
        ),
        row("no", 3, "org/h", 10, "declined", Some("card-8"), "declined"),
        row(
            "old-no",
            3,
            "org/i",
            10,
            "declined",
            Some("card-9"),
            "declined",
        ),
        row(
            "asked-again",
            3,
            "org/i",
            20,
            "expired",
            Some("card-10"),
            "expired",
        ),
        row("failed", 3, "org/j", 10, "failed", None, "none"),
        row(
            "superseded",
            3,
            "org/k",
            10,
            "superseded",
            Some("card-11"),
            "open",
        ),
    ];
    let (_dir, store) = old_store("step-83", &rows);
    for row in &rows {
        let withdrawn = row.app_id == 1 && row.id != "open-5";
        let (state, _, card_state, card) = status(&store, row.id);
        assert_eq!(
            state,
            if withdrawn { "withdrawn" } else { row.state },
            "{}",
            row.id
        );
        assert_eq!(
            (card.as_deref(), card_state.as_str()),
            (row.card, row.card_state)
        );
        assert_eq!(repos(&store, row.id), [row.repo]);
        let kept = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT json_array(proposal_id, agent_id, app_id, app_slug, hex(record_bytes),
                            hex(payload_bytes), deliver_until_ms, last_attempt_ms)
                     FROM bot_grant_proposals WHERE grant_id = ?1",
                    [row.id],
                    |row| row.get::<_, String>(0),
                )
            })
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&kept).unwrap(),
            json!([
                format!("p-{}", row.id),
                format!("agent_{:016}", row.app_id),
                row.app_id,
                format!("app-{}", row.app_id),
                "01",
                "02",
                row.until,
                row.attempted.then_some(NOW_MS),
            ])
        );
    }
    // An answered card and one that was never sent have nothing to take back.
    assert_eq!(
        owed(&store),
        [
            ("open-1".into(), Some("card-1".into())),
            ("open-3".into(), None)
        ]
    );
    let declined: Vec<(i64, String)> = store
        .with_raw_conn(|conn| {
            conn.prepare("SELECT app_id, repo FROM bot_grant_declined_repos")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .unwrap();
    assert_eq!(declined, [(3, "org/h".into())]);
    let violations: i64 = store
        .with_raw_conn(|conn| {
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
        })
        .unwrap();
    assert_eq!(violations, 0);
}

#[test]
fn an_empty_list_takes_back_an_old_stores_open_card() {
    let (_dir, store) = old_store(
        "step-83-withdraw",
        &[OldRow {
            id: "old",
            app_id: 100,
            repo: "org/archive",
            until: NOW_MS + DAY_MS,
            state: "filed",
            attempted: true,
            card: Some("old-card"),
            card_state: "open",
        }],
    );
    let bot = Binding {
        service: "github".into(),
        agent: "agent_0000000000000100".into(),
        identity: "github_app:app-100".into(),
        resources: vec![],
    };
    create_bot(&store, &bot, 100);
    store.set_authorization_mode_for_test("grants").unwrap();
    let reply = list(&store, &bot, 100, &[]).unwrap();
    assert!(reply.card.is_none());
    assert_eq!(reply.ended_grant_ids, ["old"]);
    assert_eq!(status(&store, "old").0, "withdrawn");
    assert_eq!(owed(&store), [("old".into(), Some("old-card".into()))]);
}
