use super::*;
use crate::audit::{AuditCtx, AuditOp};
use crate::record::{CredentialKind, VaultRecord};
use crate::store::{
    BotGrantProposal, BotGrantProposalOutcome, GhManifestProposalError as ProposalError,
    GhManifestProposalInput,
};

const REPO: &str = "Example-Org/New-Repo";

async fn switched(store: &EncryptedStore) -> (AgentPolicy, FleetRecordGuard) {
    let policy = setup(store, release(), bindings(2, 2));
    store
        .put_legacy_manifest_root_for_tests(
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "test",
                b"unused root".to_vec(),
                None,
            ),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    store
        .set_manifest_one_tap_audited(true, AuditCtx::admin(AuditOp::GhManifestOneTapSet))
        .unwrap();
    let batch = Batch::start(store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert_eq!(
        deliver(&guard, store, &batch.signed(), &Reports::default())
            .await
            .state,
        ResultState::Applied
    );
    (policy, guard)
}

fn input(binding: &Binding, app_id: i64) -> GhManifestProposalInput {
    GhManifestProposalInput {
        agent_id: binding.agent.clone(),
        app_id,
        app_slug: binding.identity.strip_prefix("github_app:").unwrap().into(),
        repo: REPO.into(),
        installation_permissions: BTreeMap::new(),
    }
}

fn propose(
    store: &EncryptedStore,
    input: &GhManifestProposalInput,
    now: i64,
) -> Result<BotGrantProposalOutcome, ProposalError> {
    store.propose_bot_grant(input, Some(MACHINE), || true, || now)
}

fn pending(store: &EncryptedStore, input: &GhManifestProposalInput, now: i64) -> BotGrantProposal {
    let BotGrantProposalOutcome::Pending(proposal) = propose(store, input, now).unwrap() else {
        panic!("expected a pending proposal")
    };
    proposal
}

fn status(store: &EncryptedStore, id: &str) -> (String, String, String, Option<String>) {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
        "SELECT state, filing, card_state, card_id FROM bot_grant_proposals WHERE grant_id = ?1",
        [id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
        })
        .unwrap()
}

#[tokio::test]
async fn grants_proposal_applies_after_lost_reply_and_reproposes_after_revoke() {
    let (dir, store) = taxonomy_tests::rig("grant-proposal-apply", 88);
    let (policy, guard) = switched(&store).await;
    let request = input(&policy.bindings[0], 100);
    let other = input(&policy.bindings[1], 101);
    let now = NOW as i64;
    let created = pending(&store, &request, now);
    let duplicate = pending(&store, &request, now);
    assert_eq!(created.proposal_id, duplicate.proposal_id);
    assert_eq!(created.grant_id, duplicate.grant_id);
    assert!(matches!(
        propose(&store, &other, now),
        Err(ProposalError::RepositoryPendingOtherAgent)
    ));
    assert!(matches!(
        propose(
            &store,
            &GhManifestProposalInput {
                agent_id: other.agent_id.clone(),
                ..request.clone()
            },
            now
        ),
        Err(ProposalError::HolderNotBound)
    ));

    let filing = store
        .claim_bot_grant_filing(&created.grant_id, || now)
        .unwrap()
        .unwrap();
    let record = Record::decode(&filing.record_bytes).unwrap();
    let Record::Grant(ref grant) = record else {
        panic!()
    };
    assert_eq!(grant.issued_at_ms, NOW);
    assert_eq!(grant.deliver_until_ms, NOW + DAY_MS as u64);
    assert_eq!(
        grant.computers,
        records::Computers::Listed(vec![MACHINE.into()])
    );
    let payload = GrantPayload::decode(
        &filing.payload_bytes,
        cingulate_grant::RecordFacts {
            id: &grant.id,
            computers: &[MACHINE.into()],
            payload_digest: &grant.payload_digest,
            issued_at_ms: now,
        },
    )
    .unwrap();
    assert_eq!(payload.decision(), Decision::Use);
    assert_eq!(payload.expires_at_ms(), None);
    assert!(payload.replaces().is_empty());
    assert_eq!(payload.rows()[0].groups().len(), 3);
    let row_key = payload.rows()[0].row_key().to_string();
    let signed = sign(&record, &filing.payload_bytes);
    store
        .record_bot_grant_filing(&created.grant_id, MigrationFilingOutcome::Unknown, || now)
        .unwrap();
    drop(store);
    let store = reopen_migration_store(&dir, 88);
    assert_eq!(
        deliver(&guard, &store, &signed, &Reports::default())
            .await
            .state,
        ResultState::Applied
    );
    assert_eq!(status(&store, &created.grant_id).0, "applied");
    assert_eq!(
        store
            .record_bot_grant_filing(
                &created.grant_id,
                MigrationFilingOutcome::Filed("too-late"),
                || now
            )
            .unwrap(),
        None
    );
    assert!(matches!(
        propose(&store, &request, now).unwrap(),
        BotGrantProposalOutcome::AlreadyBound
    ));
    assert!(matches!(
        propose(&store, &other, now),
        Err(ProposalError::BoundToOtherAgent)
    ));
    assert!(store
        .with_fleet_record_transaction(|tx| tx.revoke_local_fleet_row(
            &crate::fleet_record_guard::fleet_permission_id(&row_key),
            Some(MACHINE),
            NOW,
        ))
        .unwrap());
    let fresh = pending(&store, &request, now);
    assert_ne!(fresh.proposal_id, created.proposal_id);
    assert_ne!(fresh.grant_id, created.grant_id);
    let manifests: (i64, i64) = store
        .with_raw_conn(|conn| {
            conn.query_row(
        "SELECT (SELECT COUNT(*) FROM gh_manifests), (SELECT COUNT(*) FROM gh_manifest_proposals)",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    )
        })
        .unwrap();
    assert_eq!(manifests, (1, 0));
}

#[tokio::test]
async fn grants_proposal_without_a_named_fleet_refuses_and_writes_nothing() {
    let (_dir, store) = taxonomy_tests::rig("grant-proposal-fleet-unnamed", 85);
    let (policy, _) = switched(&store).await;
    let now = NOW as i64;
    let request = input(&policy.bindings[0], 100);
    let old = pending(&store, &request, now);
    for unnamed in [
        "UPDATE settings SET value = '' WHERE name = 'fleet.current'",
        "DELETE FROM settings WHERE name = 'fleet.current'",
    ] {
        store
            .with_raw_conn(|conn| conn.execute(unnamed, []))
            .unwrap();
        let before = every_table_row(&store.store);
        // The open proposal is past its deadline, so a later refusal would expire it first.
        assert!(matches!(
            propose(&store, &request, now + DAY_MS + 1),
            Err(ProposalError::FleetUnnamed)
        ));
        assert_eq!(every_table_row(&store.store), before);
    }
    assert_eq!(status(&store, &old.grant_id).0, "pending");
}

#[tokio::test]
async fn grants_proposal_card_and_expiry_end_states_never_reopen() {
    let (_dir, store) = taxonomy_tests::rig("grant-proposal-feed", 87);
    let (policy, _) = switched(&store).await;
    let now = NOW as i64;
    let input = input(&policy.bindings[0], 100);
    let p = pending(&store, &input, now);
    assert!(store.access_feed_needed(|| now).unwrap());
    store
        .claim_bot_grant_filing(&p.grant_id, || now)
        .unwrap()
        .unwrap();
    store
        .record_bot_grant_filing(&p.grant_id, MigrationFilingOutcome::Unknown, || now)
        .unwrap();
    store
        .apply_consent_answers_page(
            0,
            1,
            true,
            &[],
            &[MigrationCardAnswer::Answered {
                card_id: "old-decline",
                grant_id: Some(&p.grant_id),
                declined: true,
            }],
            || now,
        )
        .unwrap();
    assert_eq!(
        status(&store, &p.grant_id),
        (
            "declined".into(),
            "filed".into(),
            "declined".into(),
            Some("old-decline".into())
        )
    );
    store
        .record_bot_grant_filing(
            &p.grant_id,
            MigrationFilingOutcome::Filed("different"),
            || now,
        )
        .unwrap();
    assert_eq!(
        status(&store, &p.grant_id).3.as_deref(),
        Some("old-decline")
    );

    let next = pending(&store, &input, now);
    assert_ne!(next.grant_id, p.grant_id);
    store
        .claim_bot_grant_filing(&next.grant_id, || now)
        .unwrap()
        .unwrap();
    store
        .apply_consent_answers_page(
            1,
            2,
            true,
            &[],
            &[MigrationCardAnswer::Tombstone {
                card_id: "expired-early",
            }],
            || now,
        )
        .unwrap();
    store
        .record_bot_grant_filing(
            &next.grant_id,
            MigrationFilingOutcome::Filed("expired-early"),
            || now,
        )
        .unwrap();
    assert_eq!(
        status(&store, &next.grant_id),
        (
            "expired".into(),
            "filed".into(),
            "expired".into(),
            Some("expired-early".into())
        )
    );

    let failed = pending(&store, &input, now);
    assert_ne!(failed.grant_id, next.grant_id);
    store
        .claim_bot_grant_filing(&failed.grant_id, || now)
        .unwrap()
        .unwrap();
    assert_eq!(
        store.record_bot_grant_filing(&failed.grant_id, MigrationFilingOutcome::Failed, || now),
        Err(ProposalError::StoreError)
    );
    assert_eq!(status(&store, &failed.grant_id).0, "failed");

    let expires = pending(&store, &input, now);
    assert_ne!(expires.grant_id, failed.grant_id);
    let end = now + DAY_MS;
    assert_eq!(pending(&store, &input, end).grant_id, expires.grant_id);
    assert_ne!(pending(&store, &input, end + 1).grant_id, expires.grant_id);
    assert_eq!(status(&store, &expires.grant_id).2, "expired");
    assert!(store
        .claim_bot_grant_filing(&expires.grant_id, || end + 1)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn grants_proposal_replaced_app_supersedes_and_blocks_late_signed_approval() {
    let (_dir, store) = taxonomy_tests::rig("grant-proposal-app-replaced", 86);
    let (policy, guard) = switched(&store).await;
    let old = &policy.bindings[0];
    let now = NOW as i64;
    let p = pending(&store, &input(old, 100), now);
    let card = store
        .claim_bot_grant_filing(&p.grant_id, || now)
        .unwrap()
        .unwrap();
    store
        .record_bot_grant_filing(
            &p.grant_id,
            MigrationFilingOutcome::Filed("old-card"),
            || now,
        )
        .unwrap();
    assert_eq!(
        pending(&store, &input(old, 100), now).card_id.as_deref(),
        Some("old-card")
    );
    let bind = |identity: &str, holder: Option<&str>| {
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE credentials SET github_app_agent = ?2,
                       github_app_created_at_ms = CASE WHEN ?2 IS NULL THEN NULL ELSE 0 END
                     WHERE credential_id = ?1",
                    params![identity, holder],
                )
            })
            .unwrap()
    };
    bind(&old.identity, None);
    assert!(matches!(
        propose(&store, &input(old, 100), now),
        Err(ProposalError::HolderNotBound)
    ));
    let new = Binding {
        identity: "github_app:replacement".into(),
        ..old.clone()
    };
    create_bot(&store, &new, 103);
    let next = pending(&store, &input(&new, 103), now);
    assert_ne!(next.grant_id, p.grant_id);
    assert_eq!(next.ended_grant_ids, [p.grant_id.as_str()]);
    assert_eq!(status(&store, &p.grant_id).0, "superseded");
    assert_eq!(
        store.migration_withdrawals(now).unwrap(),
        [MigrationWithdrawal {
            grant_id: p.grant_id.clone(),
            card_id: Some("old-card".into()),
            drop_after_ms: now + DAY_MS,
        }]
    );

    // Rebinding the old App must not revive its superseded proposal.
    bind(&new.identity, None);
    bind(&old.identity, Some(&old.agent));
    let signed = sign(
        &Record::decode(&card.record_bytes).unwrap(),
        &card.payload_bytes,
    );
    let reports = Reports::default();
    reason(
        &deliver(&guard, &store, &signed, &reports).await,
        ResultState::Refused,
        "record_conflict",
    );
    assert!(reports.take().is_empty());
    assert_eq!(state(&store).2, 1, "only the migration grant was accepted");
}

#[tokio::test]
async fn grants_proposal_checks_merged_coverage_and_conflicts_while_paused() {
    let (_dir, store) = taxonomy_tests::rig("grant-proposal-coverage", 84);
    let (policy, guard) = switched(&store).await;
    let request = input(&policy.bindings[0], 100);
    let other = input(&policy.bindings[1], 101);
    let now = NOW as i64;
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO fleet_paused_fleets VALUES (?1, 1, NULL)",
                [FLEET],
            )
        })
        .unwrap();
    let groups: Vec<_> = DEFAULT_GITHUB_VOCABULARY
        .migration_groups()
        .map(|g| g.grant_group())
        .collect();
    for (i, subset) in [&groups[..1], &groups[1..]].into_iter().enumerate() {
        let mut grant = fixtures::grant_input(format!("{:032x}", i + 1), MACHINE);
        grant.rows[0] = RowInput {
            holder: Holder::Agent {
                agent_id: request.agent_id.clone(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Bot,
                id: "github_app:100".into(),
                destination: None,
            },
            resource: Some(Resource {
                kind: ResourceKind::Repository,
                key: format!("github:{}", REPO.to_ascii_lowercase()),
                label: REPO.to_ascii_lowercase(),
            }),
            actions: vec![],
            methods: None,
            groups: subset.to_vec(),
        };
        let (_, signed) = fixtures::device_grant(grant, FLEET, NOW, NOW + 100, &signing_key());
        assert_eq!(
            deliver(&guard, &store, &signed, &Reports::default())
                .await
                .state,
            ResultState::Applied
        );
        assert!(matches!(
            propose(&store, &other, now),
            Err(ProposalError::BoundToOtherAgent)
        ));
        if i == 0 {
            assert!(matches!(
                propose(&store, &request, now).unwrap(),
                BotGrantProposalOutcome::Pending(_)
            ));
        } else {
            assert!(matches!(
                propose(&store, &request, now).unwrap(),
                BotGrantProposalOutcome::AlreadyBound
            ));
        }
    }
}

#[tokio::test]
async fn grants_proposal_cutover_refuses_new_once_requests_without_writes() {
    let (_dir, store) = taxonomy_tests::rig("grant-proposal-no-once", 83);
    let (policy, _) = switched(&store).await;
    let binding = &policy.bindings[0];
    let before = every_table_row(&store.store);
    let error = store.request_broker_action(
        Some("plexus"),
        json!({
            "identity": binding.identity, "service": "github", "action": "github.issue.get",
            "kind": "github.issue.get", "method": "GET", "host": policy.rule_sets["github"].hosts.first().unwrap(),
            "resource": binding.resources[0], "request_sha256": "1".repeat(64), "fields": [], "stamp": {},
        }),
        |_| Ok((binding.agent.clone(), BrokerActionScope {
            owner: "reserved:prefrontal".into(), kind: "head".into(), scope_ref: "fixture-scope".into(), epoch: 1,
        })),
        || NOW as i64,
    ).err();
    assert_eq!(
        error,
        Some(crate::store::BrokerActionRequestError::GrantsMode)
    );
    assert_eq!(every_table_row(&store.store), before);
}

#[path = "bot_card_tests.rs"]
mod bot_card_tests;
