use super::super::{taxonomy_tests::rig, GitHubAppCreation};
use super::*;
use crate::fleet::{FleetError, FleetSealer};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use fixtures::{AGENT, OTHER_AGENT as OTHER};
const CUT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RETURN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BOX: &str = "fed-computer:11111111111111111111111111111111";
const HOME: &str = "fed-computer:22222222222222222222222222222222";
const APP: &str = "github_app:agent-move";
const COMPANION: &str = "opaque:github-app-webhook:agent-move";
const GRANT: &str = "SELECT COUNT(*) FROM read_grants WHERE selector = ?1 AND operation = 'policy_token' AND principal_id = 'plexus'";

fn provision(store: &EncryptedStore, slug: &str, agent: &str, id: u64) {
    store
        .create_github_app_audited(
            GitHubAppCreation {
                slug,
                agent,
                app_id: id,
                pem: &include_str!("../../tests/fixtures/github_app/test_private_key.pem")
                    .to_owned()
                    .into(),
                client_id: "fixture-client",
                relay: Some(("fixture-slot", &"fixture-webhook".to_owned().into())),
            },
            "test",
        )
        .unwrap();
    let app = store
        .github_app_install_material(&format!("github_app:{slug}"), agent)
        .unwrap();
    store
        .publish_github_app_installation(&app, agent, "test")
        .unwrap();
}

fn request(op: Op, cut: &str, agent: &str, extra: Value) -> Request {
    let mut params = json!({"cutId":cut,"refs":[{"ref_kind":"agent","ref":agent}]});
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    Request::decode(op.method(), &params).unwrap()
}

fn regular(op: Op) -> Request {
    request(op, CUT, AGENT, json!({}))
}

fn export(source: &EncryptedStore, cut: &str) -> Vec<ItemBytes> {
    let prepare = request(Op::Prepare, cut, AGENT, json!({}));
    let SourceWork::Items(items) = source.agent_move_begin_prepare(&prepare).unwrap() else {
        panic!("first prepare");
    };
    let prepared = source.agent_move_finish_source(&prepare).unwrap();
    assert_eq!(prepared["items"].as_array().unwrap().len(), items.len());
    let exported = source
        .agent_move_finish_source(&request(Op::Export, cut, AGENT, json!({})))
        .unwrap();
    assert_eq!(exported["items"].as_array().unwrap().len(), items.len());
    items
}

fn grant_count(store: &EncryptedStore) -> i64 {
    store
        .with_raw_conn(|conn| conn.query_row(GRANT, [APP], |r| r.get(0)))
        .unwrap()
}

#[test]
fn agent_move_import_stages_privately_until_activate() {
    let (_source_dir, source) = rig("agent-move-staging-source", 1);
    let (_target_dir, target) = rig("agent-move-staging-target", 2);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    target.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let stream = export(&source, CUT);
    let first = target
        .agent_move_import(&regular(Op::Import), &stream)
        .unwrap();
    assert_eq!(
        first,
        target.agent_move_import(&regular(Op::Import), &[]).unwrap()
    );
    assert!(
        !target.github_app_present(20).unwrap(),
        "import made the App live before activate"
    );
    assert!(matches!(target.meta(APP), Err(StoreOpError::NotFound)));
    assert!(matches!(
        target.meta(COMPANION),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(grant_count(&target), 0);

    target
        .agent_move_finish_local(&regular(Op::Activate))
        .unwrap();
    target
        .agent_move_finish_local(&regular(Op::Activate))
        .unwrap();
    assert!(target.github_app_present(20).unwrap());
    assert_eq!(
        target.credential_incarnation(APP).unwrap(),
        source.credential_incarnation(APP).unwrap()
    );
    assert_eq!(
        target.meta(APP).unwrap().record_version,
        source.meta(APP).unwrap().record_version
    );
    assert_eq!(grant_count(&target), 1);
    let relay = target
        .github_app_relay("agent-move")
        .ok()
        .expect("imported relay state");
    assert!(relay.current().expose() == "fixture-webhook");
    let moves: Vec<_> = target
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|e| e.op == "agent_move_in")
        .collect();
    assert_eq!(moves.len(), 1);
    assert!(moves[0].actor.ends_with(CUT));
}

#[test]
fn agent_move_release_deletes_the_app_and_companion_and_fences_creation_until_return() {
    let (_source_dir, source) = rig("agent-move-release-source", 3);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    export(&source, CUT);
    let release = request(Op::Release, CUT, AGENT, json!({"holder":"test-holder"}));
    assert_eq!(
        source.agent_move_finish_local(&release).unwrap().reply,
        json!({"enforced":true})
    );
    assert!(
        !source.github_app_present(20).unwrap(),
        "release left the source App live"
    );
    assert!(matches!(source.meta(APP), Err(StoreOpError::NotFound)));
    assert!(matches!(
        source.meta(COMPANION),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(grant_count(&source), 0);
    assert_eq!(
        source.agent_move_finish_local(&release).unwrap().released,
        [APP]
    );
    let changed = request(Op::Release, CUT, AGENT, json!({"archive":RETURN}));
    assert_eq!(
        source.agent_move_finish_local(&changed).err().unwrap().code,
        RefusalCode::IdReused
    );
    assert!(
        matches!(source.github_app_creation_check(AGENT), Err(StoreOpError::Encode(message)) if message.starts_with("agent_held_elsewhere:"))
    );
    let receive = request(Op::Import, RETURN, AGENT, json!({}));
    source.agent_move_import(&receive, &[]).unwrap();
    assert!(source.github_app_creation_check(AGENT).is_err());
    source
        .agent_move_finish_local(&request(Op::Activate, RETURN, AGENT, json!({})))
        .unwrap();
    assert!(!source.github_app_creation_check(AGENT).unwrap());
    provision(&source, "agent-move", AGENT, 21);
    assert!(source.github_app_present(21).unwrap());
}

#[test]
fn agent_move_capsule_is_not_openable_in_any_module_epoch_domain() {
    let (_dir, source) = rig("agent-move-domain", 4);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let items = export(&source, CUT);
    let body: Value =
        serde_json::from_slice(items[0].bytes.strip_prefix(capsule::MAGIC).unwrap()).unwrap();
    let decode = |key| URL_SAFE_NO_PAD.decode(body[key].as_str().unwrap()).unwrap();
    let epoch = body["binding"]["epoch"].as_u64().unwrap() as u32;
    let nonce = decode("nonce");
    let ciphertext = decode("ciphertext");
    for domain in [
        FleetSealer::Entorhinal,
        FleetSealer::Prefrontal,
        FleetSealer::MagicContext,
    ] {
        assert!(matches!(
            source.fleet_epoch_open(domain, epoch, &nonce, &ciphertext, b"agent-move-fixture"),
            Err(FleetError::EpochOpenFailed)
        ));
    }
    assert!(source
        .with_raw_conn(|conn| Ok(
            capsule::open(&source.key, conn, CUT, AGENT, &items[0].bytes).is_ok()
        ))
        .unwrap());
}

/// A computer that was removed keeps every epoch key it was given, so it could open an agent
/// that leaves under one of them. The move has to wait until no removed computer holds the
/// current key.
#[test]
fn agent_move_does_not_leave_under_a_key_that_a_removed_computer_holds() {
    let (_dir, source) = rig("agent-move-removed-holder", 5);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    source
        .with_raw_writer_mut(|conn| {
            conn.execute(
                "UPDATE fleet_epochs SET members_json = ?1",
                [json!([BOX, HOME]).to_string()],
            )
        })
        .unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let removal = crate::fleet::FleetRemoval {
        member_id: HOME.into(),
        removal_id: "removal-one".into(),
    };
    source
        .fleet_record_removals(std::slice::from_ref(&removal), 5)
        .unwrap();

    let prepare = regular(Op::Prepare);
    let refused = source.agent_move_begin_prepare(&prepare).err();
    assert_eq!(
        refused
            .expect("the agent was sealed for a removed computer")
            .code,
        RefusalCode::Unavailable
    );

    // The same move goes out once the computer is back. So the removal stopped it, not one of
    // the other faults that share this refusal.
    source.fleet_end_removals(&[removal]).unwrap();
    let Ok(SourceWork::Items(items)) = source.agent_move_begin_prepare(&prepare) else {
        panic!("a move with no removed holder was refused");
    };
    assert_eq!(items.len(), 1);
}

/// The bus may hand a vault any stream. Only the one that was sealed for the move and the
/// agent of this request is taken in; the epoch key alone would open all of them.
#[test]
fn agent_move_import_refuses_the_stream_of_another_move_or_agent() {
    let (_source_dir, source) = rig("agent-move-mixed-source", 6);
    let (_target_dir, target) = rig("agent-move-mixed-target", 7);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    target.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let stream = export(&source, CUT);
    let for_agent = |agent: &str| {
        [ItemBytes {
            agent: agent.into(),
            bytes: stream[0].bytes.clone(),
        }]
    };
    for (label, cut, agent) in [("move", RETURN, AGENT), ("agent", CUT, OTHER)] {
        let refused = target
            .agent_move_import(
                &request(Op::Import, cut, agent, json!({})),
                &for_agent(agent),
            )
            .err();
        assert_eq!(
            refused.map(|error| error.code),
            Some(RefusalCode::DigestMismatch),
            "{label}"
        );
    }
    target
        .agent_move_import(&regular(Op::Import), &for_agent(AGENT))
        .unwrap();
}

fn remote(store: &EncryptedStore) {
    store
        .with_raw_writer_mut(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms)
        VALUES ('secrets.home_member', ?1, 0)",
                [HOME],
            )
        })
        .unwrap();
}

#[test]
fn agent_move_app_import_refuses_forwarded_remote_and_can_abort_but_succeeds_after_switch() {
    use cortexkit_role_agent_data::errors::{driver_action_for, DriverAction};
    let (_source_dir, source) = rig("agent-move-role-source", 5);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let items = export(&source, CUT);
    let (_target_dir, target) = rig("agent-move-role-target", 6);
    target.seed_agent_move_epoch_for_tests(BOX).unwrap();
    remote(&target);
    let refused = target
        .agent_move_import(&regular(Op::Import), &items)
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::ParticipantFailed);
    assert_eq!(
        refused.detail.unwrap()["reason"],
        "bot_tokens_not_served_here"
    );
    assert_eq!(
        driver_action_for(Op::Import, &RefusalCode::ParticipantFailed),
        DriverAction::Abort
    );
    assert_eq!(
        target.agent_move_status(&regular(Op::Status)).unwrap()["step"],
        "none"
    );
    target.agent_move_finish_local(&regular(Op::Abort)).unwrap();
    assert!(!target.github_app_present(20).unwrap());

    let (_fleet_dir, fleet) = rig("agent-move-role-fleet-target", 7);
    fleet.seed_agent_move_epoch_for_tests(BOX).unwrap();
    remote(&fleet);
    fleet
        .with_raw_writer_mut(|conn| {
            conn.execute("UPDATE secret_permission_state SET mode = 'fleet'", [])
        })
        .unwrap();
    fleet
        .agent_move_import(&regular(Op::Import), &items)
        .unwrap();
    fleet
        .agent_move_finish_local(&regular(Op::Activate))
        .unwrap();
    assert!(fleet.github_app_present(20).unwrap());
}

#[test]
fn agent_move_staging_is_rewrapped_by_master_key_rotation() {
    let (_source_dir, source) = rig("agent-move-rotate-source", 8);
    let (_target_dir, mut target) = rig("agent-move-rotate-target", 9);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    target.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let items = export(&source, CUT);
    target
        .agent_move_import(&regular(Op::Import), &items)
        .unwrap();
    target
        .rotate_master_key_with_report(MasterKey::from_bytes([10; 32]))
        .unwrap();
    target
        .agent_move_finish_local(&regular(Op::Activate))
        .unwrap();
    assert!(target.github_app_present(20).unwrap());
}

#[test]
fn agent_move_freeze_refuses_invalidation_until_abort() {
    let (_dir, source) = rig("agent-move-frozen-invalidation", 14);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    export(&source, CUT);
    let refused = source.invalidate(APP).unwrap_err();
    assert!(
        matches!(refused, StoreOpError::Encode(message) if message.starts_with("invalid_state:") && message.contains(CUT))
    );
    assert!(source.github_app_present(20).unwrap());
    source.agent_move_finish_local(&regular(Op::Abort)).unwrap();
    source.invalidate(APP).unwrap();
    assert!(!source.github_app_present(20).unwrap());
}

#[test]
fn agent_move_receiver_reserves_its_agent_and_slug_until_abort_across_reopen() {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    let (_source_dir, source) = rig("agent-move-reserve-source", 15);
    let (target_dir, target) = rig("agent-move-reserve-target", 16);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    target.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let items = export(&source, CUT);
    target
        .agent_move_import(&regular(Op::Import), &items)
        .unwrap();
    let assert_reserved = |store: &EncryptedStore| {
        for error in [
            store.github_app_creation_check(AGENT).unwrap_err(),
            store.github_app_creation_check(OTHER).unwrap_err(),
            store
                .create(APP, &super::super::taxonomy_tests::api_record())
                .unwrap_err(),
        ] {
            assert!(
                matches!(error, StoreOpError::Encode(message) if message.starts_with("invalid_state:") && message.contains(CUT))
            );
        }
        assert!(!store.github_app_present(20).unwrap());
    };
    assert_reserved(&target);
    drop(target);
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: target_dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let target = EncryptedStore::open(sqlite, MasterKey::from_bytes([16; 32])).unwrap();
    assert_reserved(&target);
    target.agent_move_finish_local(&regular(Op::Abort)).unwrap();
    assert!(!target.github_app_creation_check(AGENT).unwrap());
    assert!(!target.github_app_creation_check(OTHER).unwrap());
    provision(&target, "agent-move", OTHER, 21);
    assert!(target.github_app_present(21).unwrap());
}

#[test]
fn agent_move_empty_receiver_reserves_only_the_agent_and_abort_preserves_release() {
    let (_dir, store) = rig("agent-move-empty-reserve", 17);
    export(&store, CUT);
    store
        .agent_move_finish_local(&request(
            Op::Release,
            CUT,
            AGENT,
            json!({"holder":"test-holder"}),
        ))
        .unwrap();
    let returning = |op| request(op, RETURN, AGENT, json!({}));
    store
        .agent_move_import(&returning(Op::Import), &[])
        .unwrap();
    assert!(
        matches!(store.github_app_creation_check(AGENT), Err(StoreOpError::Encode(message)) if message.starts_with("invalid_state:") && message.contains(RETURN))
    );
    assert!(!store.github_app_creation_check(OTHER).unwrap());
    store
        .agent_move_finish_local(&returning(Op::Abort))
        .unwrap();
    assert!(
        matches!(store.github_app_creation_check(AGENT), Err(StoreOpError::Encode(message)) if message.starts_with("agent_held_elsewhere:"))
    );
    assert!(!store.github_app_creation_check(OTHER).unwrap());
}

#[test]
fn agent_move_diverged_with_no_stream_checks_for_a_local_app() {
    let (_dir, target) = rig("agent-move-diverged-no-stream", 18);
    let request = request(Op::Diverged, RETURN, AGENT, json!({}));
    assert_eq!(
        target.agent_move_diverged(&request, &[]).unwrap()["refs"][0]["state"],
        "at_cut"
    );

    provision(&target, "agent-move", AGENT, 20);
    assert_eq!(
        target.agent_move_diverged(&request, &[]).unwrap()["refs"][0]["state"],
        "advanced"
    );
    assert!(target.github_app_present(20).unwrap());
}

#[test]
fn agent_move_divergence_uses_app_content_and_not_local_ids_or_times() {
    let (_source_dir, source) = rig("agent-move-diverged-source", 11);
    let (_target_dir, target) = rig("agent-move-diverged-target", 12);
    source.seed_agent_move_epoch_for_tests(BOX).unwrap();
    target.seed_agent_move_epoch_for_tests(BOX).unwrap();
    provision(&source, "agent-move", AGENT, 20);
    let items = export(&source, CUT);
    provision(&target, "original-slug", AGENT, 20);
    assert_eq!(
        target
            .agent_move_diverged(&regular(Op::Diverged), &items)
            .unwrap()["refs"][0]["state"],
        "at_cut"
    );
    provision(&target, "agent-move", OTHER, 22);
    let divergence = target
        .agent_move_diverged(&regular(Op::Diverged), &items)
        .unwrap();
    assert_eq!(divergence["refs"][0]["state"], "advanced");
    assert!(divergence["refs"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("slug"));
    assert_eq!(
        target
            .agent_move_import(&regular(Op::Import), &items)
            .unwrap_err()
            .code,
        RefusalCode::LocalAdvanced
    );
}
