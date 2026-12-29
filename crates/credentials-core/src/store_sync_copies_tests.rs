use super::*;
use crate::store::{CopiesEvidence, CopiesItem, CopiesListAccess, CopiesListCaller};

const LOCAL: &str = "apikey:local";
const THIRD: &str = "apikey:third";

fn access() -> CopiesListAccess<'static> {
    CopiesListAccess {
        caller: CopiesListCaller::Desktop,
        has_machine: true,
        before_deadline: &|| true,
    }
}

fn capture(store: &EncryptedStore, peer: &str, stream: &str) -> Option<CopiesEvidence> {
    store
        .capture_copies_evidence(peer, stream, peer, &access())
        .unwrap()
        .unwrap()
}

fn credential_ids(store: &EncryptedStore, evidence: &CopiesEvidence) -> Vec<String> {
    let mut ids: Vec<_> = store
        .list_copies_evidence(evidence, &access())
        .unwrap()
        .unwrap()
        .into_iter()
        .map(|item| match item {
            CopiesItem::Credential { id, .. } => id,
            CopiesItem::Secret { .. } => panic!("expected a credential"),
        })
        .collect();
    ids.sort();
    ids
}

fn live_owned(store: &EncryptedStore, id: &str) -> (String, i64) {
    item_meta(store, SyncName::Credential(id)).expect("local backing item")
}

#[test]
fn copies_evidence_uses_only_the_chosen_peer_and_older_held_versions() {
    let (_root, store) = rig("copies-three-computers", 63);
    let (_peer_root, peer) = rig("copies-peer", 64);
    let (_third_root, third) = rig("copies-third", 65);
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "local", b"old".to_vec(), None);
    let updated = VaultRecord::new_static(CredentialKind::ApiKey, "local", b"new".to_vec(), None);
    store.create(LOCAL, &record).unwrap();
    let (own_item, first) = live_owned(&store, LOCAL);
    peer.create(ID, &record).unwrap();
    third.create(THIRD, &record).unwrap();
    let peer_item = live_owned(&peer, ID).0;
    let third_item = live_owned(&third, THIRD).0;
    let published_by_third = credential(&third_item, B, THIRD, 1, b"old");
    let published_by_peer = credential(&peer_item, A, ID, 1, b"old");
    assert_eq!(
        receive(
            &store,
            B,
            1,
            &list(1, std::slice::from_ref(&published_by_third), &[])
        ),
        SyncApplyOutcome::Applied
    );
    assert!(matches!(
        receive(&peer, B, 1, &list(1, &[published_by_third], &[])),
        SyncApplyOutcome::Applied
    ));
    let mut peer_list = list(1, &[published_by_peer], &[]);
    peer_list["for_you"]["held"] = json!([{"item_id":own_item, "version":first}]);
    store
        .overwrite_unconditional_audited(LOCAL, &updated, AuditCtx::vault(AuditOp::Overwrite))
        .unwrap();
    assert_eq!(live_owned(&store, LOCAL), (own_item, 2));
    assert_eq!(receive(&store, A, 1, &peer_list), SyncApplyOutcome::Applied);

    let before = text(&store, "SELECT CAST(total_changes() AS TEXT)");
    let audit = count(&store, "audit_log");
    let changes = store.subscribe_writes();
    let proof = capture(&store, A, "pair").unwrap();
    assert_eq!(credential_ids(&store, &proof), [ID, LOCAL]);
    assert_eq!(text(&store, "SELECT CAST(total_changes() AS TEXT)"), before);
    assert_eq!(count(&store, "audit_log"), audit);
    assert!(!changes.has_changed().unwrap());
}

#[test]
fn copies_evidence_never_switches_to_a_returned_stream_or_new_incarnation() {
    let (_root, store) = rig("copies-return", 66);
    ready(&store);
    assert_eq!(
        receive(
            &store,
            A,
            1,
            &list(1, &[credential(X, A, ID, 1, b"before")], &[])
        ),
        SyncApplyOutcome::Applied
    );
    let proof = capture(&store, A, "pair").unwrap();
    let old_incarnation = store.credential_incarnation(ID).unwrap();
    let target = store.sync_removal_targets().unwrap().remove(0);
    assert!(store.confirm_sync_removal(HERE, &target, || true).unwrap());
    assert!(capture(&store, A, "pair").is_none());
    assert_eq!(credential_ids(&store, &proof), [ID]);
    assert_eq!(
        current_receive(
            &store,
            "new-key",
            1,
            &list(1, &[credential(Y, A, OTHER, 1, b"later")], &[])
        )
        .unwrap(),
        Some(SyncApplyOutcome::Applied)
    );
    assert_eq!(credential_ids(&store, &proof), [ID]);
    assert_eq!(
        credential_ids(&store, &capture(&store, A, "new-key").unwrap()),
        [OTHER]
    );

    store
        .remove_audited(ID, AuditCtx::vault(AuditOp::Remove))
        .unwrap();
    let replacement = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "local",
        b"replacement".to_vec(),
        None,
    );
    store.create(ID, &replacement).unwrap();
    assert_ne!(store.credential_incarnation(ID).unwrap(), old_incarnation);
    assert!(credential_ids(&store, &proof).is_empty());
}

#[test]
fn copies_evidence_distinguishes_empty_missing_corrupt_and_old_lists() {
    let (_root, store) = rig("copies-no-list", 67);
    assert!(capture(&store, A, "pair").is_none());
    assert_eq!(
        receive(&store, A, 1, &list(1, &[], &[])),
        SyncApplyOutcome::Applied
    );
    assert!(credential_ids(&store, &capture(&store, A, "pair").unwrap()).is_empty());
    assert!(capture(&store, A, "other-pair").is_none());
    store
        .with_raw_conn(|conn| conn.execute("UPDATE sync_retained_lists SET envelope = X'00'", []))
        .unwrap();
    assert!(capture(&store, A, "pair").is_none());
}

#[test]
fn copies_evidence_never_maps_a_peer_item_by_a_local_only_or_lent_name() {
    let (_root, store) = rig("copies-local-only-lent", 68);
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "local", b"own".to_vec(), None);
    store
        .create_audited_with_identity(
            LOCAL,
            &record,
            AuditCtx::vault(AuditOp::Put),
            None,
            crate::admin_approval::ApprovalGuard::EXEMPT,
            true,
        )
        .unwrap();
    const LENT: &str = "apikey:remote-login";
    assert_eq!(
        receive(
            &store,
            A,
            1,
            &list(
                1,
                &[
                    credential(X, A, LOCAL, 1, b"other"),
                    credential(Y, A, LENT, 1, b"old-local"),
                ],
                &[]
            )
        ),
        SyncApplyOutcome::Applied
    );
    assert!(store.is_this_computer_only(LOCAL).unwrap());
    let before = capture(&store, A, "pair").unwrap();
    assert_eq!(credential_ids(&store, &before), [LENT]);
    store
        .remove_audited(LENT, AuditCtx::vault(AuditOp::Remove))
        .unwrap();
    store
        .remote_add_audited(&crate::federation::NewRemoteRecord {
            credential_id: LENT.into(),
            home_member: format!("fed-computer:{A}"),
            refresh_adapter: Some("xai".into()),
            detected_plan: None,
            identity: Default::default(),
            home_version: 1,
            categories: vec![],
            provider_ids: vec![],
        })
        .unwrap();
    assert!(store.remote_record(LENT).unwrap().is_some());
    assert!(credential_ids(&store, &before).is_empty());
    assert!(credential_ids(&store, &capture(&store, A, "pair").unwrap()).is_empty());
}

#[test]
fn copies_evidence_follows_a_program_password_takeover_but_not_its_replacement() {
    let (_root, store) = rig("copies-program-password", 69);
    ready(&store);
    store.settle_local_programs(Some(HERE)).unwrap();
    let address = local_programs::address("sudo", A);
    let material =
        crate::agent_secret::SecretMaterial::LocalProgram("test-password".to_owned().into());
    let frame = crate::agent_secret::deposit_plaintext(&material);
    let item = json!({"item_id":X,"owner":A,"name":{"domain":"secret","id":address},
        "version":1,"created_at_ms":10,"value":{"kind":"local_program","scope":{
            "program":"sudo","use":"sudo_password","targets":[{"user":"ops"}]
        },"material":STANDARD.encode(frame.expose())}});
    assert_eq!(
        receive(&store, A, 1, &list(1, &[item], &[])),
        SyncApplyOutcome::Applied
    );
    let proof = capture(&store, A, "pair").unwrap();
    let assert_sudo = || {
        let rows = store
            .list_copies_evidence(&proof, &access())
            .unwrap()
            .unwrap();
        assert!(
            matches!(rows.as_slice(), [CopiesItem::Secret { name, kind, computer: Some(_), here: false }]
            if name == "sudo" && kind == "local_program")
        );
    };
    assert_sudo();
    let target = store.sync_removal_targets().unwrap().remove(0);
    assert!(store.confirm_sync_removal(HERE, &target, || true).unwrap());
    assert_sudo();
    store
        .with_raw_conn(|conn| {
            conn.execute("DELETE FROM sync_name_backing WHERE name=?1", [&address])
        })
        .unwrap();
    assert!(store
        .list_copies_evidence(&proof, &access())
        .unwrap()
        .unwrap()
        .is_empty());
}
