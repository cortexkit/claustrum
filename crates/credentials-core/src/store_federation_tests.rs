//! Tests for the vault release-2 (home-vault federation) schema and store APIs.

use super::*;
use crate::admin_ops::{
    apply, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
};
use crate::federation::{
    federation_gate_payload_hash, federation_self_payload_hash, member_grant_payload_hash,
    remote_membership_payload_hash, MemberGrantOperation, MemberGrantSelector, NewRemoteRecord,
    RemoteHomeState, RemoteRecordSource,
};
use crate::secret::Secret;
use crate::store::taxonomy_tests::{api_record, rig, sqlite};
use crate::store::tests::EXPECTED_LATEST_SCHEMA;

const HOME: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const OTHER: &str = "fed-computer:fedcba9876543210fedcba9876543210";
const ACTOR: &str = "route-admin";

// Adapter, stored account, incoming account, and whether the old date survives.
const PLAN_DATE_ACCOUNT_CHANGES: [(&str, &str, &str, bool); 5] = [
    ("anthropic", "person", "person:org", true),
    ("anthropic", "person:org", "person:other", false),
    ("anthropic", "person:org", "other", false),
    ("openai", "person:tenant", "person", false),
    ("openai", "person:tenant", "person:tenant", true),
];

mod remote_watch {
    use super::*;
    use crate::federation::{
        validate_remote_watch_row, RemoteHomeSuccess, RemoteRecordWrite, RemoteWatchApplyMode,
        RemoteWatchApplyResult, RemoteWatchRow,
    };

    fn row(id: &str) -> RemoteWatchRow {
        let new = new_remote(id);
        RemoteWatchRow {
            credential_id: new.credential_id,
            state: RemoteHomeState::NeedsReauth,
            refresh_adapter: new.refresh_adapter,
            identity: new.identity,
            categories: new.categories,
            provider_ids: None,
            detected_plan: new.detected_plan,
            home_version: new.home_version,
            condition: None,
            resource: None,
        }
    }

    fn full(store: &EncryptedStore, rows: &[RemoteWatchRow]) -> RemoteWatchApplyResult {
        store
            .remote_watch_apply_audited(HOME, "pair", rows, RemoteWatchApplyMode::Full, &[])
            .unwrap()
    }

    fn get(store: &EncryptedStore, id: &str) -> crate::federation::RemoteRecord {
        store.remote_record(id).unwrap().unwrap()
    }

    fn condition(reason: &str, since_ms: u64) -> Condition {
        Condition {
            reason: reason.into(),
            since_ms,
            action_url: None,
        }
    }

    #[test]
    fn remote_watch_removal_membership_probes_scale_with_existing_rows() {
        use super::super::federation_store::WATCH_REMOVAL_PROBES;

        for size in [16, 32] {
            let (_root, store) = rig("watch-removal-probes", 240);
            let mut rows: Vec<_> = (0..size)
                .map(|i| row(&format!("oauth:watch-{i}")))
                .collect();
            rows.push(row("oauth:retained"));
            rows.push(row("oauth:obsolete"));
            assert_eq!(full(&store, &rows).inserted, size + 2);
            rows.truncate(size);
            rows[0].identity.org_name = Some("changed".into());
            WATCH_REMOVAL_PROBES.with(|count| count.set(0));
            let result = store
                .remote_watch_apply_audited(
                    HOME,
                    "pair",
                    &rows,
                    RemoteWatchApplyMode::Full,
                    &["oauth:retained".into()],
                )
                .unwrap();
            // The apply checks removals twice: in a read-only preflight and again
            // inside the fenced write. Each check probes the incoming set once per row
            // and the retained set only for the two absent ids.
            assert_eq!(
                WATCH_REMOVAL_PROBES.with(|count| count.get()),
                2 * (size + 4)
            );
            assert_eq!((result.updated, result.removed), (1, 1));
            assert!(store.remote_record("oauth:retained").unwrap().is_some());
            assert!(store.remote_record("oauth:obsolete").unwrap().is_none());
        }
    }

    #[test]
    fn remote_condition_reason_accepts_64_bytes_and_refuses_65() {
        let mut input = row("oauth:watch");
        input.condition = Some(condition(&"r".repeat(64), 9_007_199_254_740_991));
        validate_remote_watch_row(HOME, &input).unwrap();
        input.condition = Some(condition(&"r".repeat(65), 0));
        assert!(validate_remote_watch_row(HOME, &input).is_err());
        input.condition = Some(condition("r", 9_007_199_254_740_992));
        assert!(validate_remote_watch_row(HOME, &input).is_err());
    }

    #[test]
    fn remote_condition_tracks_full_snapshots_but_insert_only_never_replays_existing_marks() {
        let (_root, store) = rig("watch-condition", 240);
        let mut input = row("oauth:watch");
        let id = input.credential_id.clone();
        let apply = |input: &RemoteWatchRow, mode| {
            store.remote_watch_apply_audited(HOME, "pair", std::slice::from_ref(input), mode, &[])
        };
        let mark = |id: &str| {
            store
                .remote_record_condition(id, &get(&store, id).incarnation)
                .unwrap()
        };
        let first = condition("future_reason", 7);
        let second = condition("provider_ineligible", 8);
        input.condition = Some(first.clone());
        assert_eq!(full(&store, std::slice::from_ref(&input)).inserted, 1);
        assert_eq!(mark(&id), Some(first.clone()));
        let mut replay = input.clone();
        replay.credential_id = "oauth:replayed".into();
        assert_eq!(
            apply(&replay, RemoteWatchApplyMode::InsertOnly)
                .unwrap()
                .inserted,
            1
        );
        assert_eq!(mark(&replay.credential_id), Some(first.clone()));

        let version = get(&store, &id).last_home_version;
        input.condition = Some(second.clone());
        assert_eq!(
            apply(&input, RemoteWatchApplyMode::InsertOnly)
                .unwrap()
                .updated,
            0
        );
        assert_eq!(mark(&id), Some(first.clone()));
        store.with_raw_conn(|conn| conn.execute_batch("CREATE TRIGGER reject_condition_update BEFORE INSERT ON audit_log WHEN NEW.op='remote_update' BEGIN SELECT RAISE(ABORT,'watch audit failed'); END;")).unwrap();
        assert!(apply(&input, RemoteWatchApplyMode::Full).is_err());
        assert_eq!(mark(&id), Some(first));
        store
            .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER reject_condition_update"))
            .unwrap();

        assert_eq!(
            apply(&input, RemoteWatchApplyMode::Full).unwrap().updated,
            1
        );
        assert_eq!(mark(&id), Some(second.clone()));
        assert_eq!(get(&store, &id).last_home_version, version);
        assert_eq!(
            apply(&input, RemoteWatchApplyMode::Full).unwrap().updated,
            0
        );
        input.condition = None;
        assert_eq!(
            apply(&input, RemoteWatchApplyMode::InsertOnly)
                .unwrap()
                .updated,
            0
        );
        assert_eq!(mark(&id), Some(second));
        assert_eq!(
            apply(&input, RemoteWatchApplyMode::Full).unwrap().updated,
            1
        );
        assert_eq!(mark(&id), None);
        assert_eq!(audit_rows(&store, AuditOp::RemoteUpdate).len(), 2);
    }

    #[test]
    fn provider_ids_seed_on_insert() {
        let (_root, store) = rig("watch-provider-insert", 240);
        let mut input = row("oauth:xai");
        input.refresh_adapter = Some("xai".into());
        input.provider_ids = Some(vec!["openai".into(), "anthropic".into()]);
        assert_eq!(full(&store, &[input, row("oauth:older-home")]).inserted, 2);
        assert_eq!(
            store.provider_ids("oauth:xai").unwrap(),
            ["anthropic", "openai"]
        );
        assert_eq!(
            store.remote_inventory().unwrap()[1].provider_ids,
            ["anthropic", "openai"]
        );
        assert!(store.provider_ids("oauth:older-home").unwrap().is_empty());
    }

    #[test]
    fn provider_ids_replace_atomically_and_absent_keeps_existing_set() {
        let (_root, store) = rig("watch-provider-update", 240);
        let mut input = row("oauth:watch");
        input.provider_ids = Some(vec!["anthropic".into()]);
        full(&store, std::slice::from_ref(&input));
        input.provider_ids = Some(vec!["openai".into()]);
        let before = get(&store, "oauth:watch");
        let audits = store.read_audit(None).unwrap();
        let writes = store.subscribe_writes();
        store.with_raw_conn(|conn| conn.execute_batch("CREATE TRIGGER reject_watch_update BEFORE INSERT ON audit_log WHEN NEW.op='remote_update' BEGIN SELECT RAISE(ABORT,'watch audit failed'); END;")).unwrap();
        assert!(store
            .remote_watch_apply_audited(
                HOME,
                "pair",
                std::slice::from_ref(&input),
                RemoteWatchApplyMode::Full,
                &[]
            )
            .is_err());
        assert_eq!(store.provider_ids("oauth:watch").unwrap(), ["anthropic"]);
        assert_eq!(get(&store, "oauth:watch"), before);
        assert_eq!(store.read_audit(None).unwrap(), audits);
        assert!(!writes.has_changed().unwrap());
        store
            .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER reject_watch_update"))
            .unwrap();
        assert_eq!(full(&store, std::slice::from_ref(&input)).updated, 1);
        assert!(writes.has_changed().unwrap());
        assert_eq!(store.provider_ids("oauth:watch").unwrap(), ["openai"]);
        input.provider_ids = None;
        input.identity.email = Some("updated@example.com".into());
        assert_eq!(full(&store, std::slice::from_ref(&input)).updated, 1);
        assert_eq!(store.provider_ids("oauth:watch").unwrap(), ["openai"]);
        assert_eq!(full(&store, std::slice::from_ref(&input)).updated, 0);
        input.provider_ids = Some(vec![]);
        assert_eq!(full(&store, std::slice::from_ref(&input)).updated, 1);
        assert!(store.provider_ids("oauth:watch").unwrap().is_empty());
    }

    #[test]
    fn manual_copy_stores_initial_provider_ids_and_keeps_operator_edits() {
        let (_root, store) = rig("watch-provider-manual", 240);
        let id = "oauth:xai";
        let mut new = new_remote(id);
        new.refresh_adapter = Some("xai".into());
        new.detected_plan = None;
        new.provider_ids = vec!["xai".into()];
        store.remote_add_audited(&new).unwrap();
        assert_eq!(store.provider_ids(id).unwrap(), ["xai"]);
        store
            .set_providers_audited(
                id,
                SetProvidersMode::Set,
                &["openai".into()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .unwrap();
        let before = store.remote_inventory().unwrap();
        let mut input = row(id);
        input.provider_ids = Some(vec!["anthropic".into()]);
        assert_eq!(full(&store, &[input]).skipped, [id]);
        assert_eq!(store.provider_ids(id).unwrap(), ["openai"]);
        assert_eq!(store.remote_inventory().unwrap(), before);
    }

    #[test]
    fn provider_ids_validate_shape_duplicates_and_existing_count_boundary() {
        use crate::provider_ids::{ProviderIdRule, MAX_PROVIDER_IDS_PER_CREDENTIAL};
        let mut input = row("oauth:watch");
        for (ids, rule) in [
            (vec!["Not valid".into()], ProviderIdRule::Charset),
            (vec!["a".into()], ProviderIdRule::Length),
            (
                vec!["anthropic".into(), "anthropic".into()],
                ProviderIdRule::Duplicate,
            ),
        ] {
            input.provider_ids = Some(ids);
            assert!(
                matches!(validate_remote_watch_row(HOME, &input), Err(StoreOpError::InvalidProviderId { rule: actual, .. }) if actual == rule)
            );
        }
        let mut ids: Vec<_> = (0..MAX_PROVIDER_IDS_PER_CREDENTIAL)
            .map(|i| format!("provider-{i}"))
            .collect();
        input.provider_ids = Some(ids.clone());
        assert!(validate_remote_watch_row(HOME, &input).is_ok());
        ids.push("one-too-many".into());
        input.provider_ids = Some(ids);
        assert!(
            matches!(validate_remote_watch_row(HOME, &input), Err(StoreOpError::InvalidProviderId { rule: ProviderIdRule::Count, value }) if value == "one-too-many")
        );
    }

    #[test]
    fn login_sharing_off_transaction_removes_only_automatic_state_and_audits_once() {
        use crate::federation::{MemberGrantSource, VaultSharingMember};
        let (_root, store) = rig("login-sharing-off", 253);
        let members = [VaultSharingMember {
            member_id: HOME.into(),
            pairing_id: "pair".into(),
        }];
        store
            .set_login_sharing_audited(true, "config:claustrum.jsonc")
            .unwrap();
        store.reconcile_vault_sharing_audited(&members).unwrap();
        store
            .create_member_grant_audited(
                OTHER,
                MemberGrantOperation::RemoteRead,
                &MemberGrantSelector::Exact("oauth:operator".into()),
                "pair",
            )
            .unwrap();
        let input = row("oauth:automatic");
        full(&store, &[input]);
        store
            .remote_add_audited(&new_remote("oauth:operator"))
            .unwrap();
        let grants = store.list_member_grants().unwrap();
        let records = store.list_remote_records().unwrap();
        let audits = store.read_audit(None).unwrap();
        // A failure on the setting's audit must roll back its value and every removal.
        store.with_raw_conn(|conn| conn.execute_batch("CREATE TRIGGER reject_config_audit BEFORE INSERT ON audit_log WHEN NEW.op='login_sharing_set' BEGIN SELECT RAISE(ABORT,'config audit failed'); END;")).unwrap();
        assert!(store
            .set_login_sharing_audited(false, "config:claustrum.jsonc")
            .is_err());
        assert!(store.login_sharing().unwrap());
        assert_eq!(store.list_member_grants().unwrap(), grants);
        assert_eq!(store.list_remote_records().unwrap(), records);
        assert_eq!(store.read_audit(None).unwrap(), audits);
        store
            .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER reject_config_audit"))
            .unwrap();
        assert!(store
            .set_login_sharing_audited(false, "config:claustrum.jsonc")
            .unwrap());
        assert!(!store.login_sharing().unwrap());
        assert!(store
            .list_member_grants()
            .unwrap()
            .iter()
            .all(|g| g.source == MemberGrantSource::Operator));
        assert_eq!(store.list_member_grants().unwrap().len(), 1);
        assert_eq!(store.list_remote_records().unwrap().len(), 1);
        assert_eq!(
            store.list_remote_records().unwrap()[0].source,
            RemoteRecordSource::Operator
        );
        let changes = audit_rows(&store, AuditOp::LoginSharingSet);
        assert_eq!(AuditOp::LoginSharingSet.as_str(), "login_sharing_set");
        assert_eq!(changes.len(), 2);
        assert_eq!(changes.last().unwrap().actor, "config:claustrum.jsonc");
        assert_eq!(audit_rows(&store, AuditOp::MemberGrantRevoke).len(), 4);
        assert_eq!(audit_rows(&store, AuditOp::RemoteRemove).len(), 1);
        let audits = store.read_audit(None).unwrap();
        let writes = store.subscribe_writes();
        assert!(!store
            .set_login_sharing_audited(false, "config:claustrum.jsonc")
            .unwrap());
        assert_eq!(store.read_audit(None).unwrap(), audits);
        assert!(!writes.has_changed().unwrap());
        assert_eq!(
            full(&store, &[row("oauth:late")]),
            RemoteWatchApplyResult::default()
        );
        assert!(store.remote_record("oauth:late").unwrap().is_none());
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn login_sharing_reconciler_snapshot_racing_off_cannot_restore_grants() {
        use crate::federation::VaultSharingMember;
        let (_root, store) = rig("login-sharing-race", 253);
        let members = [VaultSharingMember {
            member_id: HOME.into(),
            pairing_id: "pair".into(),
        }];
        let result = store
            .reconcile_vault_sharing_before_write(
                &members,
                || {},
                || {
                    store
                        .set_login_sharing_audited(false, "config:claustrum.jsonc")
                        .unwrap();
                },
            )
            .unwrap();
        assert_eq!(result, (0, 0));
        assert!(store.list_member_grants().unwrap().is_empty());
        assert_eq!(
            store.reconcile_vault_sharing_audited(&members).unwrap(),
            (0, 0)
        );
        store
            .set_login_sharing_audited(true, "config:claustrum.jsonc")
            .unwrap();
        assert_eq!(
            store.reconcile_vault_sharing_audited(&members).unwrap(),
            (4, 0)
        );
    }

    fn assert_watch_audit(
        store: &EncryptedStore,
        op: AuditOp,
        record: &crate::federation::RemoteRecord,
    ) {
        use sha2::{Digest, Sha256};
        let entries = audit_rows(store, op);
        let entry = entries.last().unwrap();
        assert_eq!(
            entry.credential_id.as_deref(),
            Some(record.credential_id.as_str())
        );
        assert_eq!(entry.actor, "vault");
        assert!(!entry.alarm);
        assert_eq!(entry.alarm_reason, None);
        let payload = format!(
            "{{\"home_member\":\"{}\",\"incarnation\":\"{}\"}}",
            record.home_member, record.incarnation
        );
        let expected = Sha256::digest(payload.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(entry.payload_hash.as_ref(), Some(&expected));
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn operator_commands_refuse_home_watch_removal_and_category_edits_without_writes() {
        let (_root, store) = rig("watch-operator-refusals", 253);
        let input = row("oauth:watch");
        full(&store, std::slice::from_ref(&input));
        let inventory = store.remote_inventory().unwrap();
        let audits = store.read_audit(None).unwrap();
        let generation = store.grants_generation().unwrap();
        let writes = store.subscribe_writes();
        let assert_refused = |error: StoreOpError| {
            assert_eq!(error.wire_code(), Some("remote_record_home_watch"));
            assert_eq!(error.wire_class(), Some("permanent"));
            assert_eq!(
                error.to_string(),
                format!(
                "remote_record_home_watch/permanent: {} is kept by {HOME}'s vault-sharing switch",
                input.credential_id,
            )
            );
            assert!(matches!(error, StoreOpError::RemoteRecordHomeWatch {
                credential_id, home_member
            } if credential_id == input.credential_id && home_member == HOME));
        };
        assert_refused(
            store
                .remote_remove_audited(&input.credential_id)
                .unwrap_err(),
        );
        assert_refused(
            apply(
                &store,
                AdminOpBody::RemoteRemove {
                    v: ADMIN_OP_SCHEMA_V2,
                    credential_id: input.credential_id.clone(),
                },
                ACTOR,
                crate::admin_approval::ApprovalContext::Exempt,
            )
            .unwrap_err(),
        );
        for mode in [
            SetCategoryMode::Set,
            SetCategoryMode::Add,
            SetCategoryMode::Remove,
        ] {
            assert_refused(
                store
                    .set_categories_audited(
                        &input.credential_id,
                        mode,
                        &["custom-team".into()],
                        AuditCtx::admin(AuditOp::SetCategory),
                    )
                    .unwrap_err(),
            );
        }
        // Even a category no-op cannot claim local ownership of the home's set.
        assert_refused(
            store
                .set_categories_audited(
                    &input.credential_id,
                    SetCategoryMode::Set,
                    &input.categories,
                    AuditCtx::admin(AuditOp::SetCategory),
                )
                .unwrap_err(),
        );
        assert_refused(
            store
                .remote_convert_home_watch_audited(&input.credential_id, OTHER)
                .unwrap_err(),
        );
        assert_eq!(store.remote_inventory().unwrap(), inventory);
        assert_eq!(store.read_audit(None).unwrap(), audits);
        assert_eq!(store.grants_generation().unwrap(), generation);
        assert!(!writes.has_changed().unwrap());
    }

    #[test]
    fn operator_commands_convert_needs_reauth_in_place_with_operator_audit() {
        use sha2::{Digest, Sha256};
        let (_root, store) = rig("watch-operator-convert", 254);
        let mut input = row("oauth:watch");
        input.condition = Some(condition("future_reason", 5));
        full(&store, std::slice::from_ref(&input));
        let incarnation = get(&store, &input.credential_id).incarnation;
        assert_eq!(
            store
                .remote_record_condition(&input.credential_id, &incarnation)
                .unwrap(),
            input.condition
        );
        store
            .set_providers_audited(
                &input.credential_id,
                SetProvidersMode::Set,
                &["anthropic".into()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .unwrap();
        store
            .set_plan_audited(
                &input.credential_id,
                Some("max_5x"),
                AuditCtx::admin(AuditOp::SetPlan),
            )
            .unwrap();
        let mut expected = store.remote_inventory().unwrap();
        expected[0].record.source = RemoteRecordSource::Operator;
        expected[0].record.home_pairing_id = None;
        let generation = store.grants_generation().unwrap();
        let audit_count = store.read_audit(None).unwrap().len();
        let writes = store.subscribe_writes();
        let converted = store
            .remote_convert_home_watch_audited(&input.credential_id, HOME)
            .unwrap();
        assert_eq!(converted, expected[0].record);
        assert_eq!(
            store
                .remote_record_condition(&input.credential_id, &incarnation)
                .unwrap(),
            None
        );
        assert_eq!(converted.last_home_state, RemoteHomeState::NeedsReauth);
        assert_eq!(store.remote_inventory().unwrap(), expected);
        assert_eq!(store.grants_generation().unwrap(), generation);
        assert!(writes.has_changed().unwrap());
        let audits = store.read_audit(None).unwrap();
        assert_eq!(audits.len(), audit_count + 1);
        let entry = audits.last().unwrap();
        assert_eq!(entry.op, "remote_add");
        assert_eq!(
            entry.credential_id.as_deref(),
            Some(input.credential_id.as_str())
        );
        assert_eq!(entry.actor, HOME);
        assert!(entry.alarm);
        assert_eq!(entry.alarm_reason.as_deref(), Some("admin_write"));
        let payload = format!("{{\"incarnation\":\"{}\"}}", converted.incarnation);
        let expected_hash = Sha256::digest(payload.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(entry.payload_hash.as_ref(), Some(&expected_hash));
        assert_eq!(store.verify_audit_chain().unwrap(), None);

        assert!(store
            .remote_watch_remove_audited(HOME, None)
            .unwrap()
            .is_empty());
        assert_eq!(full(&store, &[]), RemoteWatchApplyResult::default());
        assert_eq!(store.remote_inventory().unwrap(), expected);
        assert!(matches!(
            store.remote_convert_home_watch_audited(&input.credential_id, HOME),
            Err(StoreOpError::AlreadyExists)
        ));
        store
            .set_categories_audited(
                &input.credential_id,
                SetCategoryMode::Add,
                &["custom-team".into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        store.remote_remove_audited(&input.credential_id).unwrap();
    }

    #[test]
    fn operator_commands_conversion_rolls_back_when_its_audit_fails() {
        let (_root, store) = rig("watch-operator-atomic", 255);
        full(&store, &[row("oauth:watch")]);
        let inventory = store.remote_inventory().unwrap();
        let audits = store.read_audit(None).unwrap();
        let generation = store.grants_generation().unwrap();
        store
            .with_raw_conn(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER fail_operator_add BEFORE INSERT ON audit_log \
             WHEN NEW.op = 'remote_add' BEGIN SELECT RAISE(ABORT, 'add audit failed'); END;",
                )
            })
            .unwrap();
        let writes = store.subscribe_writes();
        assert!(store
            .remote_convert_home_watch_audited("oauth:watch", HOME)
            .is_err());
        assert_eq!(store.remote_inventory().unwrap(), inventory);
        assert_eq!(store.read_audit(None).unwrap(), audits);
        assert_eq!(store.grants_generation().unwrap(), generation);
        assert!(!writes.has_changed().unwrap());
    }

    #[test]
    fn seeds_snapshot_metadata_and_audits_as_vault() {
        let (_root, store) = rig("watch-seed", 243);
        let input = row("oauth:watch");
        let generation = store.grants_generation().unwrap();
        let writes = store.subscribe_writes();
        assert_eq!(
            full(&store, std::slice::from_ref(&input)),
            RemoteWatchApplyResult {
                inserted: 1,
                ..Default::default()
            }
        );
        assert!(writes.has_changed().unwrap());
        let saved = get(&store, &input.credential_id);
        assert_eq!(saved.source, RemoteRecordSource::HomeWatch);
        assert_eq!(saved.home_pairing_id.as_deref(), Some("pair"));
        assert_eq!(saved.home_member, HOME);
        assert!(crate::federation::is_lower_hex_16_bytes(&saved.incarnation));
        assert_eq!(saved.last_home_state, input.state);
        assert_eq!(saved.last_home_version, input.home_version);
        assert_eq!(saved.identity, input.identity);
        assert_eq!(saved.refresh_adapter, input.refresh_adapter);
        assert_eq!(saved.detected_plan, input.detected_plan);
        assert_eq!(
            saved.detected_plan_tier_observed_at_ms,
            Some(1_700_000_000_000)
        );
        assert_eq!(
            store.categories(&input.credential_id).unwrap(),
            input.categories
        );
        assert_eq!(store.grants_generation().unwrap(), generation + 1);
        assert_watch_audit(&store, AuditOp::RemoteAdd, &saved);
        store.remote_watch_remove_audited(HOME, None).unwrap();
        full(&store, &[input]);
        assert_ne!(get(&store, "oauth:watch").incarnation, saved.incarnation);
    }

    #[test]
    fn empty_diffs_do_not_signal_including_version_and_plan_time_only_changes() {
        let (_root, store) = rig("watch-noop", 244);
        let mut input = row("oauth:watch");
        let writes = store.subscribe_writes();
        assert_eq!(full(&store, &[]), RemoteWatchApplyResult::default());
        assert!(store
            .remote_watch_remove_audited(HOME, None)
            .unwrap()
            .is_empty());
        assert!(!writes.has_changed().unwrap());
        full(&store, std::slice::from_ref(&input));
        let writes = store.subscribe_writes();
        let before = get(&store, "oauth:watch");
        let audit = store.read_audit(None).unwrap();
        input.home_version += 100;
        input.detected_plan.as_mut().unwrap().observed_at_ms += 100;
        input.categories.push("llm-provider".into());
        assert_eq!(
            full(&store, std::slice::from_ref(&input)),
            RemoteWatchApplyResult::default()
        );
        assert_eq!(
            store
                .remote_watch_apply_audited(
                    HOME,
                    "pair",
                    &[input],
                    RemoteWatchApplyMode::InsertOnly,
                    &[]
                )
                .unwrap(),
            RemoteWatchApplyResult::default()
        );
        assert!(store
            .remote_watch_remove_audited(HOME, Some("pair"))
            .unwrap()
            .is_empty());
        assert_eq!(get(&store, "oauth:watch"), before);
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert!(
            !writes.has_changed().unwrap(),
            "a successful no-op transaction would wake subscribers"
        );
    }

    #[test]
    fn updates_each_metadata_field_in_place_without_replaying_home_version() {
        let (_root, store) = rig("watch-update", 245);
        let mut input = row("oauth:watch");
        full(&store, std::slice::from_ref(&input));
        let incarnation = get(&store, "oauth:watch").incarnation;
        let generation = store.grants_generation().unwrap();
        for change in 0..6 {
            match change {
                0 => input.refresh_adapter = Some("openai".into()),
                1 => input.identity.email = Some("updated@example.com".into()),
                2 => input.categories = vec!["custom-team".into()],
                3 => input.detected_plan.as_mut().unwrap().raw = Some("updated".into()),
                4 => input.detected_plan.as_mut().unwrap().tier = Some("max_5x".into()),
                5 => {
                    store
                        .remote_record_apply_home_state(
                            "oauth:watch",
                            &incarnation,
                            RemoteHomeState::NeedsReauth,
                            "needs_reauth",
                        )
                        .unwrap();
                    input.state = RemoteHomeState::Active;
                }
                _ => unreachable!(),
            }
            input.home_version += 1;
            assert_eq!(full(&store, std::slice::from_ref(&input)).updated, 1);
            let saved = get(&store, "oauth:watch");
            assert_eq!(saved.incarnation, incarnation);
            assert_eq!(saved.last_home_version, 4);
            assert_eq!(saved.identity, input.identity);
            assert_eq!(saved.refresh_adapter, input.refresh_adapter);
            assert_eq!(saved.detected_plan, input.detected_plan);
            assert_eq!(saved.last_home_state, input.state);
            assert_eq!(store.categories("oauth:watch").unwrap(), input.categories);
            assert_watch_audit(&store, AuditOp::RemoteUpdate, &saved);
        }
        assert_eq!(get(&store, "oauth:watch").last_home_error, None);
        assert_eq!(audit_rows(&store, AuditOp::RemoteUpdate).len(), 6);
        assert_eq!(store.grants_generation().unwrap(), generation + 1);
    }

    #[test]
    fn watch_plan_date_carries_only_for_the_same_subscription_account() {
        let (_root, store) = rig("watch-plan-account", 214);
        for (i, (adapter, old_id, new_id, keep)) in
            PLAN_DATE_ACCOUNT_CHANGES.into_iter().enumerate()
        {
            let id = format!("oauth:{adapter}:watch-{i}");
            let mut input = row(&id);
            input.refresh_adapter = Some(adapter.into());
            input.identity.account_id = Some(old_id.into());
            assert_eq!(full(&store, std::slice::from_ref(&input)).inserted, 1);
            let old_date = input.detected_plan.as_ref().unwrap().observed_at_ms;

            let new_date = old_date + 100;
            let plan = input.detected_plan.as_mut().unwrap();
            plan.observed_at_ms = new_date;
            plan.raw = Some("updated plan metadata".into());
            input.identity.account_id = Some(new_id.into());
            input.home_version += 1;
            assert_eq!(full(&store, std::slice::from_ref(&input)).updated, 1);

            let stored = get(&store, &id);
            assert_eq!(stored.identity, input.identity);
            assert_eq!(
                stored.detected_plan_tier_observed_at_ms,
                Some(if keep { old_date } else { new_date }),
                "{adapter}: {old_id} -> {new_id}"
            );
        }
    }

    #[test]
    fn plan_value_time_tracks_account_and_tier_not_snapshot_version() {
        let (_root, store) = rig("watch-plan-time", 246);
        let mut input = row("oauth:watch");
        full(&store, std::slice::from_ref(&input));
        let mut expected = 1_700_000_000_000;
        for change in 0..6 {
            input.detected_plan.as_mut().unwrap().observed_at_ms += 10;
            let time = input.detected_plan.as_ref().unwrap().observed_at_ms;
            match change {
                0 => {
                    input.home_version = 1;
                    input.detected_plan.as_mut().unwrap().raw = Some("raw-change".into());
                }
                1 => {
                    input.identity.account_id = Some("other-account".into());
                    expected = time;
                }
                2 => {
                    input.detected_plan.as_mut().unwrap().tier = Some("max_5x".into());
                    expected = time;
                }
                3 => input.detected_plan.as_mut().unwrap().tier = None,
                4 => {
                    input.detected_plan.as_mut().unwrap().tier = Some("max_5x".into());
                    expected = time;
                }
                5 => input.detected_plan = None,
                _ => unreachable!(),
            }
            assert_eq!(full(&store, std::slice::from_ref(&input)).updated, 1);
            assert_eq!(
                get(&store, "oauth:watch").detected_plan_tier_observed_at_ms,
                if change == 3 || change == 5 {
                    None
                } else {
                    Some(expected)
                }
            );
        }
    }

    #[test]
    fn skips_existing_holders_and_insert_only_never_updates_or_removes() {
        let (_root, store) = rig("watch-collisions", 247);
        store
            .create_audited(
                "oauth:local",
                &oauth_record(),
                AuditCtx::admin(AuditOp::Put),
            )
            .unwrap();
        let operator = add_remote(&store, "oauth:operator");
        store
            .remote_watch_apply_audited(
                OTHER,
                "other-pair",
                &[row("oauth:other")],
                RemoteWatchApplyMode::Full,
                &[],
            )
            .unwrap();
        store
            .remote_watch_apply_audited(
                HOME,
                "old-pair",
                &[row("oauth:old-pair")],
                RemoteWatchApplyMode::Full,
                &[],
            )
            .unwrap();
        let holders = store.remote_inventory().unwrap();
        let collision_rows = [
            row("oauth:local"),
            row("oauth:operator"),
            row("oauth:other"),
            row("oauth:old-pair"),
        ];
        let writes = store.subscribe_writes();
        for mode in [RemoteWatchApplyMode::Full, RemoteWatchApplyMode::InsertOnly] {
            let result = store
                .remote_watch_apply_audited(HOME, "pair", &collision_rows, mode, &[])
                .unwrap();
            assert_eq!(
                result,
                RemoteWatchApplyResult {
                    skipped: collision_rows
                        .iter()
                        .map(|r| r.credential_id.clone())
                        .collect(),
                    ..Default::default()
                }
            );
        }
        assert!(!writes.has_changed().unwrap());
        assert_eq!(store.remote_inventory().unwrap(), holders);
        assert_eq!(local_rows(&store, "oauth:local"), 1);
        assert_eq!(get(&store, "oauth:operator"), operator);
        full(&store, &[row("oauth:installed"), row("oauth:unlisted")]);
        let mut stale = row("oauth:installed");
        stale.refresh_adapter = None;
        let before = get(&store, "oauth:installed");
        let result = store
            .remote_watch_apply_audited(
                HOME,
                "pair",
                &[stale, row("oauth:new")],
                RemoteWatchApplyMode::InsertOnly,
                &[],
            )
            .unwrap();
        assert_eq!(
            result,
            RemoteWatchApplyResult {
                inserted: 1,
                ..Default::default()
            }
        );
        assert_eq!(get(&store, "oauth:installed"), before);
        assert!(store.remote_record("oauth:unlisted").unwrap().is_some());
    }

    #[test]
    fn retained_invalid_rows_stay_exactly_as_they_were() {
        let (_root, store) = rig("watch-retained", 248);
        full(&store, &[row("oauth:x"), row("oauth:gone")]);
        let before = get(&store, "oauth:x");
        let mut invalid = row("oauth:x");
        invalid.categories = vec!["not a category".into()];
        assert!(validate_remote_watch_row(HOME, &invalid).is_err());
        let retained = vec![
            invalid.credential_id,
            "unheld".into(),
            "category:unparseable|id".into(),
        ];
        let result = store
            .remote_watch_apply_audited(
                HOME,
                "pair",
                &[row("oauth:y")],
                RemoteWatchApplyMode::Full,
                &retained,
            )
            .unwrap();
        assert_eq!(
            result,
            RemoteWatchApplyResult {
                inserted: 1,
                removed: 1,
                ..Default::default()
            }
        );
        assert_eq!(get(&store, "oauth:x"), before);
        assert_eq!(store.categories("oauth:x").unwrap(), ["llm-provider"]);
        assert!(store.remote_record("oauth:y").unwrap().is_some());
    }

    #[test]
    fn removals_clean_metadata_without_cascades_and_respect_home_source_and_pairing() {
        let (_root, store) = rig("watch-removals", 249);
        full(&store, &[row("oauth:gone")]);
        store
            .remote_watch_apply_audited(
                HOME,
                "new-pair",
                &[row("oauth:keep")],
                RemoteWatchApplyMode::Full,
                &[],
            )
            .unwrap();
        store
            .remote_watch_apply_audited(
                OTHER,
                "pair",
                &[row("oauth:other")],
                RemoteWatchApplyMode::Full,
                &[],
            )
            .unwrap();
        let operator = add_remote(&store, "oauth:operator");
        store
            .create_audited(
                "oauth:local",
                &oauth_record(),
                AuditCtx::admin(AuditOp::Put),
            )
            .unwrap();
        store.with_raw_conn(|conn| {
            conn.pragma_update(None, "foreign_keys", "OFF")?;
            for id in ["oauth:gone", "oauth:keep"] {
                conn.execute("INSERT INTO remote_record_provider_ids (credential_id, provider_id) VALUES (?1, 'anthropic')", [id])?;
                conn.execute("INSERT INTO remote_record_plan_tiers (credential_id, plan_tier) VALUES (?1, 'max_5x')", [id])?;
                conn.execute("INSERT INTO auth_events (credential_id, kind, ts_ms) VALUES (?1, 'refresh_failed', 1)", [id])?;
            }
            Ok(())
        }).unwrap();
        let gone = get(&store, "oauth:gone");
        let generation = store.grants_generation().unwrap();
        assert_eq!(full(&store, &[]).removed, 1);
        assert_watch_audit(&store, AuditOp::RemoteRemove, &gone);
        assert_eq!(store.grants_generation().unwrap(), generation + 1);
        let count =
            |id: &str| -> i64 {
                store
                    .with_raw_conn(|conn| {
                        conn.query_row(
                "SELECT (SELECT COUNT(*) FROM remote_records WHERE credential_id = ?1) \
                 + (SELECT COUNT(*) FROM remote_record_categories WHERE credential_id = ?1) \
                 + (SELECT COUNT(*) FROM remote_record_provider_ids WHERE credential_id = ?1) \
                 + (SELECT COUNT(*) FROM remote_record_plan_tiers WHERE credential_id = ?1) \
                 + (SELECT COUNT(*) FROM auth_events WHERE credential_id = ?1)", [id], |r| r.get(0))
                    })
                    .unwrap()
            };
        assert_eq!(count("oauth:gone"), 0);
        assert_eq!(count("oauth:keep"), 5);
        assert!(store
            .remote_watch_remove_audited(HOME, Some("new-pair"))
            .unwrap()
            .is_empty());
        let keep = get(&store, "oauth:keep");
        assert_eq!(
            store
                .remote_watch_remove_audited(HOME, None)
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&keep)
        );
        assert_eq!(count("oauth:keep"), 0);
        assert_watch_audit(&store, AuditOp::RemoteRemove, &keep);
        assert_eq!(store.grants_generation().unwrap(), generation + 2);
        assert_eq!(get(&store, "oauth:operator"), operator);
        assert_eq!(get(&store, "oauth:other").home_member, OTHER);
        assert_eq!(local_rows(&store, "oauth:local"), 1);
        // A changed pairing removes the old row and permits a fresh incarnation.
        full(&store, &[row("oauth:again")]);
        let before = get(&store, "oauth:again");
        assert_eq!(
            store
                .remote_watch_remove_audited(HOME, Some("replacement"))
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&before)
        );
        store
            .remote_watch_apply_audited(
                HOME,
                "replacement",
                &[row("oauth:again")],
                RemoteWatchApplyMode::Full,
                &[],
            )
            .unwrap();
        assert_ne!(get(&store, "oauth:again").incarnation, before.incarnation);
    }

    #[test]
    fn audit_failures_roll_back_entire_apply_and_remove_without_signals() {
        let (_root, store) = rig("watch-atomic", 250);
        full(&store, &[row("oauth:update"), row("oauth:remove")]);
        let inventory = store.remote_inventory().unwrap();
        let audits = store.read_audit(None).unwrap();
        let generation = store.grants_generation().unwrap();
        let writes = store.subscribe_writes();
        store
            .with_raw_conn(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER fail_watch_remove BEFORE INSERT ON audit_log \
             WHEN NEW.op = 'remote_remove' BEGIN SELECT RAISE(ABORT, 'remove audit failed'); END;",
                )
            })
            .unwrap();
        let mut updated = row("oauth:update");
        updated.categories = vec!["custom-team".into()];
        assert!(store
            .remote_watch_apply_audited(
                HOME,
                "pair",
                &[updated, row("oauth:new")],
                RemoteWatchApplyMode::Full,
                &[]
            )
            .is_err());
        assert_eq!(store.remote_inventory().unwrap(), inventory);
        assert_eq!(store.read_audit(None).unwrap(), audits);
        assert_eq!(store.grants_generation().unwrap(), generation);
        assert!(!writes.has_changed().unwrap());
        store
            .with_raw_conn(|conn| {
                conn.execute_batch(
                    "DROP TRIGGER fail_watch_remove; \
             CREATE TRIGGER fail_second_watch_remove BEFORE INSERT ON audit_log \
             WHEN NEW.op = 'remote_remove' AND (SELECT count(*) FROM remote_records) = 0 \
             BEGIN SELECT RAISE(ABORT, 'second remove audit failed'); END;",
                )
            })
            .unwrap();
        assert!(store.remote_watch_remove_audited(HOME, None).is_err());
        assert_eq!(store.remote_inventory().unwrap(), inventory);
        assert_eq!(store.read_audit(None).unwrap(), audits);
        assert_eq!(store.grants_generation().unwrap(), generation);
        assert!(!writes.has_changed().unwrap());
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn read_path_keeps_owning_versions_fetch_outcomes_and_home_errors() {
        use crate::federation::{RemoteHomeSuccess, RemoteRecordWrite};
        let (_root, store) = rig("watch-read-path", 251);
        let mut input = row("oauth:watch");
        full(&store, std::slice::from_ref(&input));
        let incarnation = get(&store, "oauth:watch").incarnation;
        assert_eq!(
            store
                .remote_record_note_fetch_outcome("oauth:watch", &incarnation, "home_unavailable")
                .unwrap(),
            RemoteRecordWrite::Changed
        );
        assert_eq!(
            store
                .remote_record_apply_home_state(
                    "oauth:watch",
                    &incarnation,
                    RemoteHomeState::NeedsReauth,
                    "needs_reauth"
                )
                .unwrap(),
            RemoteRecordWrite::Changed
        );
        assert_eq!(
            full(&store, std::slice::from_ref(&input)),
            RemoteWatchApplyResult::default()
        );
        assert_eq!(
            get(&store, "oauth:watch").last_home_error.as_deref(),
            Some("needs_reauth")
        );
        assert_eq!(
            store
                .remote_record_apply_success(
                    "oauth:watch",
                    &incarnation,
                    &RemoteHomeSuccess {
                        home_version: 100,
                        refresh_adapter: input.refresh_adapter.clone(),
                        detected_plan: input.detected_plan.clone(),
                        identity: input.identity.clone(),
                        recheck_pending: false,
                    }
                )
                .unwrap(),
            RemoteRecordWrite::Changed
        );
        input.categories = vec!["custom-team".into()];
        assert_eq!(full(&store, &[input]).updated, 1);
        let saved = get(&store, "oauth:watch");
        assert_eq!(saved.last_home_version, 100);
        assert_eq!(saved.last_home_state, RemoteHomeState::NeedsReauth);
        assert_eq!(saved.last_home_error, None);
        assert_eq!(
            saved.last_fetch_outcome.as_deref(),
            Some("home_unavailable")
        );
        assert_eq!(saved.source, RemoteRecordSource::HomeWatch);
        assert_eq!(saved.home_pairing_id.as_deref(), Some("pair"));
    }

    #[test]
    fn public_row_validation_is_shared_by_add_and_apply_without_writes() {
        let (_root, store) = rig("watch-validation", 252);
        let writes = store.subscribe_writes();
        for invalid in 0..7 {
            let mut input = row("oauth:watch");
            let home = if invalid == 2 { "not-a-member" } else { HOME };
            match invalid {
                0 => input.credential_id.clear(),
                1 => input.credential_id = "category:reserved".into(),
                2 => {}
                3 => input.identity.account_id = Some(" ".into()),
                4 => input.detected_plan.as_mut().unwrap().tier = Some("invalid tier".into()),
                5 => input.categories = vec!["invalid category".into()],
                6 => input.home_version = u64::MAX,
                _ => unreachable!(),
            }
            let expected = validate_remote_watch_row(home, &input)
                .unwrap_err()
                .to_string();
            let add = NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: input.credential_id.clone(),
                home_member: home.into(),
                refresh_adapter: input.refresh_adapter.clone(),
                detected_plan: input.detected_plan.clone(),
                identity: input.identity.clone(),
                home_version: input.home_version,
                categories: input.categories.clone(),
            };
            assert_eq!(
                store.remote_add_audited(&add).unwrap_err().to_string(),
                expected
            );
            assert_eq!(
                store
                    .remote_watch_apply_audited(
                        home,
                        "pair",
                        &[input],
                        RemoteWatchApplyMode::Full,
                        &[]
                    )
                    .unwrap_err()
                    .to_string(),
                expected
            );
        }
        let mut corrupt = row("oauth:watch");
        corrupt.state = RemoteHomeState::Corrupt;
        assert!(validate_remote_watch_row(HOME, &corrupt).is_err());
        assert!(!writes.has_changed().unwrap());
        assert!(store.list_remote_records().unwrap().is_empty());
        assert!(store.read_audit(None).unwrap().is_empty());
    }

    fn chatgpt_row(id: &str, person: Option<&str>) -> RemoteWatchRow {
        let mut input = row(id);
        input.refresh_adapter = Some("openai".into());
        input.identity.account_id = Some("workspace-synthetic-shared".into());
        input.identity.person_id = person.map(str::to_owned);
        input
    }

    fn listed_person(store: &EncryptedStore, id: &str) -> Option<String> {
        let snapshot = store
            .scoped_inventory_snapshot(
                crate::store::ScopedInventoryCaller::Principal {
                    kind: "reserved",
                    id: "broca",
                },
                &crate::store::DeclaredGrantSet::empty(),
                false,
            )
            .unwrap()
            .unwrap()
            .list;
        let row = snapshot.rows.iter().find(|row| row.id == id).unwrap();
        row.identity.as_ref().unwrap().person_id.clone()
    }

    fn grant_list(store: &EncryptedStore, id: &str) {
        store
            .create_read_grant_audited(
                "reserved",
                "broca",
                SelectorKind::Exact,
                id,
                GrantOperation::List,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    #[test]
    fn shared_chatgpt_copies_store_and_list_the_person_their_home_sent() {
        let (_root, store) = rig("watch-chatgpt-person", 253);
        let seat = "chatgpt:openai";
        let unknown = "chatgpt:openai:unknown";
        let claude = "oauth:anthropic:claude";
        let mut claude_row = row(claude);
        claude_row.identity.person_id = Some("person-synthetic-claude".into());
        let mut rows = vec![
            chatgpt_row(seat, Some("person-synthetic-first")),
            chatgpt_row(unknown, None),
            claude_row,
        ];
        rows.sort_by(|left, right| left.credential_id.cmp(&right.credential_id));
        assert_eq!(full(&store, &rows).inserted, 3);
        for id in [seat, unknown, claude] {
            grant_list(&store, id);
        }
        assert_eq!(
            get(&store, seat).identity.person_id.as_deref(),
            Some("person-synthetic-first")
        );
        assert_eq!(
            listed_person(&store, seat).as_deref(),
            Some("person-synthetic-first")
        );
        // A copy whose home sent no person id has none.
        assert_eq!(get(&store, unknown).identity.person_id, None);
        assert_eq!(listed_person(&store, unknown), None);
        // Claude's person UUID never becomes part of a copy.
        assert_eq!(get(&store, claude).identity.person_id, None);
        assert_eq!(listed_person(&store, claude), None);

        // An unchanged snapshot is not a change, so the stored person compares equal.
        assert_eq!(full(&store, &rows), RemoteWatchApplyResult::default());

        let moved = rows
            .iter_mut()
            .find(|row| row.credential_id == seat)
            .unwrap();
        moved.identity.person_id = Some("person-synthetic-relogin".into());
        assert_eq!(full(&store, &rows).updated, 1);
        assert_eq!(
            listed_person(&store, seat).as_deref(),
            Some("person-synthetic-relogin")
        );

        let forgotten = rows
            .iter_mut()
            .find(|row| row.credential_id == seat)
            .unwrap();
        forgotten.identity.person_id = None;
        assert_eq!(full(&store, &rows).updated, 1);
        assert_eq!(listed_person(&store, seat), None);
    }

    #[test]
    fn a_malformed_home_person_id_is_dropped_and_the_copy_kept() {
        let (_root, store) = rig("watch-chatgpt-malformed-person", 254);
        let mut input = chatgpt_row("chatgpt:openai", Some("person/with/slashes"));
        validate_remote_watch_row(HOME, &input).unwrap();
        assert_eq!(full(&store, std::slice::from_ref(&input)).inserted, 1);
        assert_eq!(get(&store, "chatgpt:openai").identity.person_id, None);
        // keep_valid_home_person_id, which runs on a received snapshot row before
        // validation, drops the malformed value so the row still applies.
        crate::federation::keep_valid_home_person_id(&mut input);
        assert_eq!(input.identity.person_id, None);
        let mut valid = chatgpt_row("chatgpt:openai", Some("person-synthetic-first"));
        crate::federation::keep_valid_home_person_id(&mut valid);
        assert_eq!(
            valid.identity.person_id.as_deref(),
            Some("person-synthetic-first")
        );
    }

    const ADDRESS: &str = "https://server.example.test:443/team%2fmcp";

    fn mcp_row(id: &str, resource: Option<&str>) -> RemoteWatchRow {
        let mut input = row(id);
        input.refresh_adapter = Some("mcp".into());
        input.resource = resource.map(str::to_owned);
        input
    }

    #[test]
    fn a_full_snapshot_sets_moves_and_clears_a_copy_server_address() {
        let (_root, store) = rig("watch-mcp-address", 252);
        let id = "oauth:mcp:server.example.test";
        let apply = |resource: Option<&str>| full(&store, &[mcp_row(id, resource)]);
        assert_eq!(apply(Some(ADDRESS)).inserted, 1);
        assert_eq!(get(&store, id).mcp_resource(), Some(ADDRESS));
        assert_eq!(apply(Some(ADDRESS)), RemoteWatchApplyResult::default());
        let other = "https://server.example.test/other";
        assert_eq!(apply(Some(other)).updated, 1);
        assert_eq!(get(&store, id).mcp_resource(), Some(other));

        // Retrying skipped inserts never replays an existing copy's older metadata.
        let retry = store
            .remote_watch_apply_audited(
                HOME,
                "pair",
                &[mcp_row(id, Some(ADDRESS))],
                RemoteWatchApplyMode::InsertOnly,
                &[],
            )
            .unwrap();
        assert_eq!(retry, RemoteWatchApplyResult::default());
        assert_eq!(get(&store, id).mcp_resource(), Some(other));

        // A home too old to send the address leaves it unknown instead of outdated.
        assert_eq!(apply(None).updated, 1);
        assert_eq!(get(&store, id).mcp_resource(), None);
        assert_eq!(apply(None), RemoteWatchApplyResult::default());
        // The store applies the same rule as the decoder to a caller that skipped it.
        assert_eq!(
            apply(Some("http://server.example.test/")),
            RemoteWatchApplyResult::default()
        );
        assert!(store
            .read_audit(None)
            .unwrap()
            .iter()
            .all(|entry| !format!("{entry:?}").contains("server.example.test/")));
    }

    #[test]
    fn a_token_read_and_an_operator_takeover_keep_a_copy_server_address() {
        let (_root, store) = rig("watch-mcp-address-read", 251);
        let id = "oauth:mcp:server.example.test";
        let input = mcp_row(id, Some(ADDRESS));
        assert_eq!(full(&store, std::slice::from_ref(&input)).inserted, 1);
        let success = RemoteHomeSuccess {
            home_version: input.home_version + 1,
            refresh_adapter: input.refresh_adapter.clone(),
            detected_plan: None,
            identity: input.identity.clone(),
            recheck_pending: false,
        };
        assert_eq!(
            store
                .remote_record_apply_success(id, &get(&store, id).incarnation, &success)
                .unwrap(),
            RemoteRecordWrite::Changed
        );
        assert_eq!(get(&store, id).mcp_resource(), Some(ADDRESS));
        let kept = store.remote_convert_home_watch_audited(id, HOME).unwrap();
        assert_eq!(kept.source, RemoteRecordSource::Operator);
        assert_eq!(kept.mcp_resource(), Some(ADDRESS));
        // A copy added by hand has never had a snapshot to take an address from.
        let mut by_hand = new_remote("oauth:mcp:by-hand");
        by_hand.refresh_adapter = Some("mcp".into());
        assert_eq!(
            store.remote_add_audited(&by_hand).unwrap().mcp_resource(),
            None
        );
    }

    #[test]
    fn a_store_from_before_server_addresses_reads_and_upgrades_its_copies_as_unknown() {
        let (_root, sqlite) = sqlite("watch-mcp-address-behind", 250);
        migrate_through_for_test(&sqlite, REMOTE_RESOURCE_SCHEMA_VERSION - 1).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([250; 32])).unwrap();
        let mut by_hand = new_remote("oauth:mcp:server.example.test");
        by_hand.refresh_adapter = Some("mcp".into());
        let before = store.remote_add_audited(&by_hand).unwrap();
        assert_eq!(before.mcp_resource(), None);
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "INSERT INTO hub_login_homes \
                     (home_member, generation, pairing_id, skipped_ids_json, reapply) \
                     VALUES (?1, 5, 'pair', '[]', 0)",
                    [HOME],
                )
            })
            .unwrap();
        let inventory = store.remote_inventory().unwrap();
        assert_eq!(inventory[0].record, before);

        EncryptedStore::migrate(&store.store).unwrap();
        assert_eq!(store.remote_inventory().unwrap(), inventory);
        // The next read of the list this vault already accepted applies it once more,
        // because the older version could not store the addresses in it.
        let home = store.hub_login_home_state(HOME).unwrap().unwrap();
        assert!(home.reapply);
        assert_eq!(home.generation.get(), 5);
    }

    #[test]
    fn a_token_read_keeps_the_copy_person_until_the_account_changes() {
        let (_root, store) = rig("watch-chatgpt-person-read", 255);
        let id = "chatgpt:openai";
        let input = chatgpt_row(id, Some("person-synthetic-first"));
        assert_eq!(full(&store, std::slice::from_ref(&input)).inserted, 1);
        let incarnation = get(&store, id).incarnation;
        let mut success = RemoteHomeSuccess {
            home_version: input.home_version,
            refresh_adapter: input.refresh_adapter.clone(),
            detected_plan: input.detected_plan.clone(),
            identity: RecordIdentity {
                person_id: None,
                ..input.identity.clone()
            },
            recheck_pending: false,
        };
        // The first read only moves the state to active; the person survives it.
        assert_eq!(
            store
                .remote_record_apply_success(id, &incarnation, &success)
                .unwrap(),
            RemoteRecordWrite::Changed
        );
        assert_eq!(
            get(&store, id).identity.person_id.as_deref(),
            Some("person-synthetic-first")
        );
        // A token reply never carries the person, which alone is not a change.
        assert_eq!(
            store
                .remote_record_apply_success(id, &incarnation, &success)
                .unwrap(),
            RemoteRecordWrite::Unchanged
        );
        success.identity.account_id = Some("workspace-synthetic-other".into());
        assert_eq!(
            store
                .remote_record_apply_success(id, &incarnation, &success)
                .unwrap(),
            RemoteRecordWrite::Changed
        );
        let stored = get(&store, id);
        assert_eq!(
            stored.identity.account_id.as_deref(),
            Some("workspace-synthetic-other")
        );
        assert_eq!(stored.identity.person_id, None);
    }
}

#[test]
fn remote_success_plan_date_carries_only_for_the_same_subscription_account() {
    let (_root, store) = rig("remote-success-plan-account", 215);
    for (i, (adapter, old_id, new_id, keep)) in PLAN_DATE_ACCOUNT_CHANGES.into_iter().enumerate() {
        let id = format!("oauth:{adapter}:remote-{i}");
        let mut initial = new_remote(&id);
        initial.refresh_adapter = Some(adapter.into());
        initial.identity.account_id = Some(old_id.into());
        let stored = store.remote_add_audited(&initial).unwrap();
        let mut plan = initial.detected_plan.unwrap();
        let old_date = plan.observed_at_ms;
        let new_date = old_date + 100;
        plan.observed_at_ms = new_date;
        let mut identity = initial.identity;
        identity.account_id = Some(new_id.into());
        let success = crate::federation::RemoteHomeSuccess {
            home_version: initial.home_version + 1,
            refresh_adapter: initial.refresh_adapter,
            detected_plan: Some(plan),
            identity,
            recheck_pending: false,
        };

        store
            .remote_record_apply_success(&id, &stored.incarnation, &success)
            .unwrap();

        let stored = store.remote_record(&id).unwrap().unwrap();
        assert_eq!(stored.identity, success.identity);
        assert_eq!(
            stored.detected_plan_tier_observed_at_ms,
            Some(if keep { old_date } else { new_date }),
            "{adapter}: {old_id} -> {new_id}"
        );
    }
}

#[test]
fn remote_plan_value_time_survives_same_tier_fetches_and_moves_on_changes() {
    let (_root, store) = rig("remote-plan-value-time", 191);
    let id = "oauth:anthropic:remote";
    let first = add_remote(&store, id);
    assert_eq!(
        first.detected_plan_tier_observed_at_ms,
        Some(1_700_000_000_000)
    );
    let mut success = crate::federation::RemoteHomeSuccess {
        home_version: 5,
        refresh_adapter: first.refresh_adapter.clone(),
        detected_plan: first.detected_plan.clone(),
        identity: first.identity.clone(),
        recheck_pending: false,
    };
    success.detected_plan.as_mut().unwrap().observed_at_ms += 100;
    store
        .remote_record_apply_success(id, &first.incarnation, &success)
        .unwrap();
    assert_eq!(
        store
            .remote_record(id)
            .unwrap()
            .unwrap()
            .detected_plan_tier_observed_at_ms,
        first.detected_plan_tier_observed_at_ms
    );
    success.detected_plan.as_mut().unwrap().tier = Some("max_5x".into());
    store
        .remote_record_apply_success(id, &first.incarnation, &success)
        .unwrap();
    assert_eq!(
        store
            .remote_record(id)
            .unwrap()
            .unwrap()
            .detected_plan_tier_observed_at_ms,
        Some(1_700_000_000_100)
    );
    store
        .set_plan_audited(id, Some("pro"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    let row = store.remote_inventory().unwrap().remove(0);
    assert!(row.plan_tier_observed_at_ms.is_some());
    store.with_raw_conn(|conn| conn.execute("UPDATE remote_records SET detected_plan_tier_observed_at_ms=NULL WHERE credential_id=?1", [id])).unwrap();
    success.detected_plan.as_mut().unwrap().observed_at_ms += 100;
    store
        .remote_record_apply_success(id, &first.incarnation, &success)
        .unwrap();
    assert_eq!(
        store
            .remote_record(id)
            .unwrap()
            .unwrap()
            .detected_plan_tier_observed_at_ms,
        None
    );
}

fn new_remote(id: &str) -> NewRemoteRecord {
    NewRemoteRecord {
        provider_ids: Vec::new(),
        credential_id: id.to_string(),
        home_member: HOME.to_string(),
        refresh_adapter: Some("anthropic".to_string()),
        detected_plan: Some(crate::plan_detection::DetectedPlan {
            tier: Some("max_20x".to_string()),
            raw: Some("default_claude_max_20x".to_string()),
            observed_at_ms: 1_700_000_000_000,
        }),
        identity: RecordIdentity {
            account_id: Some("acct-1".to_string()),
            email: Some("me@example.com".to_string()),
            org_name: None,
            ..Default::default()
        },
        home_version: 4,
        categories: vec!["llm-provider".to_string()],
    }
}

#[test]
fn remote_operator_plan_since_roundtrips_and_does_not_inherit_on_tier_change() {
    let (_root, store) = rig("remote-plan-since", 213);
    let id = "oauth:anthropic:remote";
    add_remote(&store, id);
    store
        .set_plan_since_audited(id, Some("plus"), Some(1), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    assert_eq!(
        store.remote_inventory().unwrap()[0].plan_tier_since_ms,
        Some(1)
    );
    let observed = store.remote_inventory().unwrap()[0].plan_tier_observed_at_ms;
    let audit = store.read_audit(None).unwrap();
    store
        .set_plan_since_audited(id, Some("plus"), Some(1), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    assert_eq!(store.read_audit(None).unwrap(), audit);
    store
        .set_plan_since_audited(id, Some("plus"), Some(2), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    assert_eq!(
        store.remote_inventory().unwrap()[0].plan_tier_observed_at_ms,
        observed
    );
    store
        .set_plan_audited(id, Some("pro"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    assert_eq!(
        store.remote_inventory().unwrap()[0].plan_tier_since_ms,
        None
    );
    store
        .set_plan_since_audited(id, Some("pro"), Some(2), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    store
        .set_plan_audited(id, None, AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    assert_eq!(
        store.remote_inventory().unwrap()[0].plan_tier_since_ms,
        None
    );
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

fn add_remote(store: &EncryptedStore, id: &str) -> crate::federation::RemoteRecord {
    store
        .remote_add_audited(&new_remote(id))
        .expect("remote add")
}

fn local_rows(store: &EncryptedStore, id: &str) -> i64 {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM credentials WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )
        })
        .unwrap()
}

fn audit_rows(store: &EncryptedStore, op: AuditOp) -> Vec<AuditEntry> {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.op == op.as_str())
        .collect()
}

fn store_body(
    id: &str,
    record: VaultRecord,
    audit_op: AdminAuditOp,
    mode: StoreMode,
) -> AdminOpBody {
    AdminOpBody::Store {
        this_computer_only: None,
        items: None,
        v: ADMIN_OP_SCHEMA_V1,
        id: id.to_string(),
        record: Box::new(record),
        audit_op,
        mode,
    }
}

fn oauth_record() -> VaultRecord {
    VaultRecord::new_oauth(
        "opencode",
        "anthropic",
        crate::oauth::OAuthCredential {
            access_token: "access".to_string().into(),
            refresh_token: "refresh".to_string().into(),
            expires_at_ms: Some(9_999),
            token_url: "https://t.test/token".into(),
            client_id: Some("c".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"access".to_vec(),
    )
}

/// Every creator below must refuse the id while it is a remote record, and leave no
/// `credentials` row behind. Each test names the creator it stands for.
fn assert_refused_as_remote(
    store: &EncryptedStore,
    id: &str,
    result: Result<serde_json::Value, StoreOpError>,
) {
    assert!(
        matches!(result, Err(StoreOpError::CredentialIdIsRemote(_))),
        "creating a local record under a remote id must be refused by name: {result:?}"
    );
    assert_eq!(local_rows(store, id), 0, "no local row may be left behind");
    assert!(
        store.remote_record(id).unwrap().is_some(),
        "the remote record stays"
    );
}

#[test]
fn release_2_migrations_follow_release_1_and_keep_existing_rows_and_grants() {
    assert_eq!(VAULT_RELEASE_1_SCHEMA_VERSION, 18);
    assert_eq!(
        FEDERATION_SCHEMA_VERSION,
        VAULT_RELEASE_1_SCHEMA_VERSION + 1
    );
    let versions: Vec<u32> = MIGRATIONS.iter().map(|m| m.version).collect();
    let release_2: Vec<u32> = versions
        .iter()
        .copied()
        .filter(|version| *version > VAULT_RELEASE_1_SCHEMA_VERSION)
        .collect();
    // Every migration after release 1 follows it contiguously, up to the newest. A gap
    // or a reordered number fails here; adding the next migration needs no edit.
    assert_eq!(
        release_2,
        (VAULT_RELEASE_1_SCHEMA_VERSION + 1..=newest_migration_version()).collect::<Vec<_>>()
    );
    assert_eq!(*versions.last().unwrap(), newest_migration_version());

    let (_root, sqlite) = sqlite("federation-migrate", 190);
    migrate_through_for_test(&sqlite, VAULT_RELEASE_1_SCHEMA_VERSION).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([190; 32])).unwrap();
    store
        .create_audited("apikey:zai", &api_record(), AuditCtx::admin(AuditOp::Put))
        .unwrap();
    store
        .create_pre_provenance_grant_for_test(
            "reserved",
            "broca",
            SelectorKind::Exact,
            "apikey:zai",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let grants_before = store.list_read_grants().unwrap();
    let metas_before = store.list_meta().unwrap();
    let audit_before = store.read_audit(None).unwrap();

    EncryptedStore::migrate(&store.store).unwrap();

    assert_eq!(
        store.store.with_conn(read_schema_version).unwrap(),
        newest_migration_version()
    );
    for table in [
        "remote_records",
        "remote_record_categories",
        "remote_record_provider_ids",
        "remote_record_plan_tiers",
        "member_grants",
        "remote_issue_seen",
        "pending_transfers",
        "outgoing_transfers",
        "settings",
    ] {
        assert!(
            store
                .with_raw_conn(|conn| table_exists(conn, table))
                .unwrap(),
            "{table} must exist after the release-2 migrations"
        );
    }
    assert_eq!(store.list_read_grants().unwrap(), grants_before);
    let mut metas_after = store.list_meta().unwrap();
    // Migration 33 assigned row identities; the inventory now exposes them.
    // Every pre-existing metadata field must still compare byte-for-byte.
    for (_, meta) in &mut metas_after {
        assert_eq!(meta.incarnation.as_deref().unwrap().len(), 32);
        meta.incarnation = None;
    }
    assert_eq!(metas_after, metas_before);
    assert_eq!(store.read_audit(None).unwrap(), audit_before);
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

/// Custody on B: the remote-record table cannot hold a token, because it has no column
/// that could. A column added later for one would redden this.
#[test]
fn remote_records_has_no_payload_or_oauth_column() {
    let (_root, store) = rig("federation-columns", 191);
    let columns: Vec<String> = store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare("SELECT name FROM pragma_table_info('remote_records')")?;
            let names = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(names)
        })
        .unwrap();
    assert!(columns.contains(&"incarnation".to_string()), "{columns:?}");
    for column in &columns {
        for forbidden in [
            "payload",
            "oauth",
            "token",
            "envelope",
            "secret",
            "refresh_token",
        ] {
            assert!(
                !column.contains(forbidden) || column == "refresh_adapter",
                "remote_records must not have a {forbidden} column, found {column}"
            );
        }
    }
}

#[test]
fn a_release_1_binary_refuses_a_release_2_store_naming_both_versions() {
    let (_root, store) = rig("federation-release-1", 192);
    let recorded = store.store.with_conn(read_schema_version).unwrap();
    assert!(recorded >= FEDERATION_SCHEMA_VERSION);
    // The same check a release-1 binary runs, with release 1's own newest version.
    let error = refuse_store_ahead_of_binary(recorded, VAULT_RELEASE_1_SCHEMA_VERSION)
        .expect_err("a release-1 binary must refuse a release-2 store");
    let rendered = error.to_string();
    assert!(
        rendered.contains(&format!("schema {recorded}"))
            && rendered.contains(&format!("knows {VAULT_RELEASE_1_SCHEMA_VERSION})")),
        "the refusal must name both versions: {rendered}"
    );
    // And this binary opens its own store.
    refuse_store_ahead_of_binary(recorded, newest_migration_version()).unwrap();
    EncryptedStore::migrate(&store.store).unwrap();
}

#[test]
fn put_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-put", 193);
    add_remote(&store, "apikey:zai");
    let result = apply(
        &store,
        store_body(
            "apikey:zai",
            api_record(),
            AdminAuditOp::Put,
            StoreMode::Create,
        ),
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert_refused_as_remote(&store, "apikey:zai", result);
    // `put --replace` on an id with no local row must not create one either.
    let replaced = apply(
        &store,
        store_body(
            "apikey:zai",
            api_record(),
            AdminAuditOp::Overwrite,
            StoreMode::ReplaceUnconditional,
        ),
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert!(replaced.is_err(), "{replaced:?}");
    assert_eq!(local_rows(&store, "apikey:zai"), 0);
}

#[test]
fn import_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-import", 194);
    add_remote(&store, "oauth:anthropic");
    let result = apply(
        &store,
        store_body(
            "oauth:anthropic",
            oauth_record(),
            AdminAuditOp::Import,
            StoreMode::Create,
        ),
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert_refused_as_remote(&store, "oauth:anthropic", result);
    let replaced = apply(
        &store,
        AdminOpBody::StoreWithIdentityPolicy {
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "oauth:anthropic".into(),
            record: Box::new(oauth_record()),
            audit_op: AdminAuditOp::Import,
            clear_identity: false,
            keep_granted_scopes: None,
            replace_account: None,
        },
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert!(replaced.is_err(), "{replaced:?}");
    assert_eq!(local_rows(&store, "oauth:anthropic"), 0);
}

#[test]
fn login_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-login", 195);
    add_remote(&store, "oauth:anthropic");
    let result = apply(
        &store,
        store_body(
            "oauth:anthropic",
            oauth_record(),
            AdminAuditOp::Login,
            StoreMode::Create,
        ),
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert_refused_as_remote(&store, "oauth:anthropic", result);
    let replaced = apply(
        &store,
        store_body(
            "oauth:anthropic",
            oauth_record(),
            AdminAuditOp::Login,
            StoreMode::ReplaceUnconditional,
        ),
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert!(replaced.is_err(), "{replaced:?}");
    assert_eq!(local_rows(&store, "oauth:anthropic"), 0);
}

#[test]
fn mint_signing_key_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-signing", 196);
    add_remote(&store, "signing:agent-assertion:1");
    let der =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der.as_ref())
    );
    let record = VaultRecord::new_static(
        CredentialKind::SigningKey,
        "operator",
        pem.into_bytes(),
        None,
    );
    let result = apply(
        &store,
        store_body(
            "signing:agent-assertion:1",
            record,
            AdminAuditOp::Put,
            StoreMode::Create,
        ),
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert_refused_as_remote(&store, "signing:agent-assertion:1", result);
}

#[test]
fn mint_kem_key_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-kem", 197);
    add_remote(&store, "kem:push");
    let pem = crate::kem::generate_key().unwrap();
    let record =
        VaultRecord::new_static(CredentialKind::KemKey, "operator", pem.into_bytes(), None);
    let result = apply(
        &store,
        store_body("kem:push", record, AdminAuditOp::Put, StoreMode::Create),
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert_refused_as_remote(&store, "kem:push", result);
}

/// `transfer init` creates the vault's transfer key as a new KEM record.
#[test]
fn transfer_init_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-transfer-init", 198);
    add_remote(&store, "kem:vault-transfer:1");
    let pem = crate::kem::generate_key().unwrap();
    let record =
        VaultRecord::new_static(CredentialKind::KemKey, "operator", pem.into_bytes(), None);
    let result = store
        .create_audited(
            "kem:vault-transfer:1",
            &record,
            AuditCtx::route_admin(AuditOp::Put, ACTOR),
        )
        .map(|_| serde_json::Value::Null);
    assert_refused_as_remote(&store, "kem:vault-transfer:1", result);
}

/// Accepting a transfer creates a new static record under the body's id.
#[test]
fn transfer_accept_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-transfer-accept", 199);
    add_remote(&store, "apikey:openai");
    let result = store
        .create_audited(
            "apikey:openai",
            &api_record(),
            AuditCtx::route_admin(AuditOp::TransferIn, OTHER),
        )
        .map(|_| serde_json::Value::Null);
    assert_refused_as_remote(&store, "apikey:openai", result);
    assert!(audit_rows(&store, AuditOp::TransferIn).is_empty());
}

#[test]
fn deposit_cookie_refuses_an_id_held_by_a_remote_record() {
    let (_root, store) = rig("federation-cookie", 200);
    add_remote(&store, "cookie:example.com:ada");
    let result = store
        .deposit_cookie(
            "cookie:example.com:ada",
            &Secret::new("session=abc".to_owned()),
            "consent-123",
            None,
            "reserved:cerebellum",
        )
        .map(|_| serde_json::Value::Null);
    assert_refused_as_remote(&store, "cookie:example.com:ada", result);
}

#[test]
fn remote_add_refuses_an_id_held_by_a_local_record() {
    let (_root, store) = rig("federation-remote-add", 201);
    store
        .create_audited(
            "oauth:anthropic",
            &api_record(),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    let result = store.remote_add_audited(&new_remote("oauth:anthropic"));
    assert!(
        matches!(result, Err(StoreOpError::CredentialIdIsLocal)),
        "{result:?}"
    );
    assert!(store.remote_record("oauth:anthropic").unwrap().is_none());
    assert!(audit_rows(&store, AuditOp::RemoteAdd).is_empty());
    // A second add of an existing remote id is refused too: re-homing is remove, add.
    add_remote(&store, "oauth:openai");
    assert!(matches!(
        store.remote_add_audited(&new_remote("oauth:openai")),
        Err(StoreOpError::AlreadyExists)
    ));
}

/// The trigger is what refuses the remote insert, not a check in `remote_add_audited`:
/// a raw insert into `remote_records` for a local id is refused the same way.
#[test]
fn the_id_triggers_refuse_raw_inserts_in_both_directions() {
    let (_root, store) = rig("federation-triggers", 202);
    store
        .create_audited("apikey:zai", &api_record(), AuditCtx::admin(AuditOp::Put))
        .unwrap();
    add_remote(&store, "oauth:anthropic");
    let into_remote = store.with_raw_conn(|conn| {
        conn.execute(
            "INSERT INTO remote_records (credential_id, home_member, incarnation, kind, \
             last_home_version, last_home_state, created_at_ms, updated_at_ms) \
             VALUES ('apikey:zai', ?1, ?2, 'oauth', 1, 'active', 0, 0)",
            rusqlite::params![HOME, "0".repeat(32)],
        )
    });
    assert!(
        matches!(into_remote, Err(StoreOpError::CredentialIdIsLocal)),
        "{into_remote:?}"
    );
    let into_local = store.with_raw_conn(|conn| {
        conn.execute(
            "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms) \
             VALUES ('oauth:anthropic', 1, '00', 'active', X'00', 0)",
            [],
        )
    });
    assert!(
        matches!(into_local, Err(StoreOpError::CredentialIdIsRemote(_))),
        "{into_local:?}"
    );
    let renamed = store.with_raw_conn(|conn| {
        conn.execute(
            "UPDATE credentials SET credential_id = 'oauth:anthropic' WHERE credential_id = 'apikey:zai'",
            [],
        )
    });
    assert!(
        matches!(renamed, Err(StoreOpError::CredentialIdIsRemote(_))),
        "{renamed:?}"
    );
}

#[test]
fn remote_add_and_remove_are_audited_with_the_home_member_and_incarnation() {
    let (_root, store) = rig("federation-remote-audit", 203);
    let first = add_remote(&store, "oauth:anthropic");
    assert_eq!(first.home_member, HOME);
    assert!(crate::federation::is_lower_hex_16_bytes(&first.incarnation));
    assert_eq!(first.last_home_version, 4);
    assert_eq!(first.last_home_state, RemoteHomeState::Active);
    assert_eq!(first.identity.account_id.as_deref(), Some("acct-1"));
    assert_eq!(
        first.detected_plan,
        new_remote("oauth:anthropic").detected_plan
    );
    assert_eq!(
        store.categories("oauth:anthropic").unwrap(),
        ["llm-provider"]
    );
    let added = audit_rows(&store, AuditOp::RemoteAdd);
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].credential_id.as_deref(), Some("oauth:anthropic"));
    assert_eq!(added[0].actor, HOME);
    assert_eq!(
        added[0].payload_hash.as_deref(),
        Some(
            remote_membership_payload_hash(&first.incarnation)
                .unwrap()
                .as_str()
        )
    );

    let removed = store.remote_remove_audited("oauth:anthropic").unwrap();
    assert_eq!(removed.incarnation, first.incarnation);
    let removals = audit_rows(&store, AuditOp::RemoteRemove);
    assert_eq!(removals.len(), 1);
    assert_eq!(
        removals[0].credential_id.as_deref(),
        Some("oauth:anthropic")
    );
    assert_eq!(removals[0].actor, HOME);
    assert_eq!(added[0].payload_hash, removals[0].payload_hash);
    assert!(matches!(
        store.remote_remove_audited("oauth:anthropic"),
        Err(StoreOpError::NotFound)
    ));

    let again = add_remote(&store, "oauth:anthropic");
    assert_ne!(
        again.incarnation, first.incarnation,
        "re-adding mints a new incarnation"
    );
    assert_eq!(store.list_remote_records().unwrap(), vec![again]);
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn remote_remove_deletes_every_remote_row_with_foreign_keys_off() {
    let (_root, store) = rig("federation-remote-remove", 204);
    add_remote(&store, "oauth:anthropic");
    let ctx = || AuditCtx::route_admin(AuditOp::SetCategory, ACTOR);
    store
        .set_categories_audited(
            "oauth:anthropic",
            SetCategoryMode::Add,
            &["custom-team".into()],
            ctx(),
        )
        .unwrap();
    store
        .set_providers_audited(
            "oauth:anthropic",
            SetProvidersMode::Set,
            &["anthropic".into()],
            AuditCtx::route_admin(AuditOp::SetProviders, ACTOR),
        )
        .unwrap();
    store
        .set_plan_audited(
            "oauth:anthropic",
            Some("max_5x"),
            AuditCtx::route_admin(AuditOp::SetPlan, ACTOR),
        )
        .unwrap();
    let count = |store: &EncryptedStore| -> i64 {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT (SELECT COUNT(*) FROM remote_records) \
                          + (SELECT COUNT(*) FROM remote_record_categories) \
                          + (SELECT COUNT(*) FROM remote_record_provider_ids) \
                          + (SELECT COUNT(*) FROM remote_record_plan_tiers)",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap()
    };
    assert_eq!(count(&store), 1 + 2 + 1 + 1);
    store
        .with_raw_conn(|conn| conn.pragma_update(None, "foreign_keys", "OFF"))
        .unwrap();
    store.remote_remove_audited("oauth:anthropic").unwrap();
    assert_eq!(count(&store), 0, "no remote_* row may survive a remove");
}

#[test]
fn set_category_providers_and_plan_write_the_remote_tables_for_a_remote_id() {
    let (_root, store) = rig("federation-remote-metadata", 205);
    add_remote(&store, "oauth:anthropic");
    let generation = store.grants_generation().unwrap();
    assert!(store
        .set_categories_audited(
            "oauth:anthropic",
            SetCategoryMode::Set,
            &["custom-team".into()],
            AuditCtx::route_admin(AuditOp::SetCategory, ACTOR),
        )
        .unwrap());
    assert_eq!(store.grants_generation().unwrap(), generation + 1);
    assert_eq!(
        store
            .set_providers_audited(
                "oauth:anthropic",
                SetProvidersMode::Add,
                &["anthropic".into()],
                AuditCtx::route_admin(AuditOp::SetProviders, ACTOR),
            )
            .unwrap(),
        ["anthropic"]
    );
    assert_eq!(
        store
            .set_plan_audited(
                "oauth:anthropic",
                Some("max_5x"),
                AuditCtx::route_admin(AuditOp::SetPlan, ACTOR),
            )
            .unwrap()
            .as_deref(),
        Some("max_5x")
    );
    assert_eq!(
        store.categories("oauth:anthropic").unwrap(),
        ["custom-team"]
    );
    assert_eq!(
        store.provider_ids("oauth:anthropic").unwrap(),
        ["anthropic"]
    );
    let (remote, local): ((i64, i64, String), i64) = store
        .with_raw_conn(|conn| {
            let remote = conn.query_row(
                "SELECT (SELECT COUNT(*) FROM remote_record_categories), \
                        (SELECT COUNT(*) FROM remote_record_provider_ids), \
                        (SELECT plan_tier FROM remote_record_plan_tiers WHERE credential_id = 'oauth:anthropic')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            let local = conn.query_row(
                "SELECT (SELECT COUNT(*) FROM credential_categories) \
                      + (SELECT COUNT(*) FROM credential_provider_ids) \
                      + (SELECT COUNT(*) FROM credential_plan_tiers)",
                [],
                |row| row.get(0),
            )?;
            Ok((remote, local))
        })
        .unwrap();
    assert_eq!(remote, (1, 1, "max_5x".to_string()));
    assert_eq!(
        local, 0,
        "a remote id never reaches the local metadata tables"
    );
    // The audit rows are the same shape a local id gets.
    let targets: Vec<String> = store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter_map(|entry| entry.credential_id)
        .collect();
    for expected in [
        "category:oauth:anthropic|custom-team",
        "providers:oauth:anthropic|anthropic",
        "plan:oauth:anthropic||max_5x",
    ] {
        assert!(
            targets.iter().any(|target| target == expected),
            "{expected} in {targets:?}"
        );
    }
    // An id that is neither local nor remote is still not found.
    assert!(matches!(
        store.set_plan_audited("oauth:none", None, AuditCtx::admin(AuditOp::SetPlan)),
        Err(StoreOpError::NotFound)
    ));
    assert!(matches!(
        store.set_categories_audited(
            "oauth:none",
            SetCategoryMode::Set,
            &[],
            AuditCtx::admin(AuditOp::SetCategory)
        ),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn remote_chatgpt_scoped_rows_keep_account_but_omit_person() {
    let (_root, store) = rig("remote-chatgpt-person", 207);
    let mut remote = new_remote("chatgpt:openai");
    remote.refresh_adapter = Some("openai".into());
    remote.identity.account_id = Some("workspace-synthetic-remote".into());
    remote.identity.person_id = Some("person-synthetic-remote".into());
    store.remote_add_audited(&remote).unwrap();
    store
        .create_read_grant_audited(
            "reserved",
            "broca",
            SelectorKind::Exact,
            "chatgpt:openai",
            GrantOperation::List,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let snapshot = store
        .scoped_inventory_snapshot(
            crate::store::ScopedInventoryCaller::Principal {
                kind: "reserved",
                id: "broca",
            },
            &crate::store::DeclaredGrantSet::empty(),
            false,
        )
        .unwrap()
        .unwrap()
        .list;
    let row = snapshot
        .rows
        .iter()
        .find(|row| row.id == "chatgpt:openai")
        .unwrap();
    let identity = row.identity.as_ref().unwrap();
    assert_eq!(
        identity.account_id.as_deref(),
        Some("workspace-synthetic-remote")
    );
    assert_eq!(identity.person_id, None);
}

#[test]
fn scoped_coverage_treats_a_remote_id_and_its_categories_as_existing() {
    let (_root, store) = rig("federation-coverage", 206);
    add_remote(&store, "oauth:anthropic");
    let grant = |kind: SelectorKind, selector: &str| {
        store
            .create_read_grant_audited(
                "reserved",
                "broca",
                kind,
                selector,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap()
    };
    grant(SelectorKind::Category, "custom-team");
    let before = store
        .evaluate_scoped_coverage(
            "reserved",
            "broca",
            "oauth:anthropic",
            GrantOperation::Read,
            &crate::store::DeclaredGrantSet::empty(),
        )
        .unwrap();
    assert!(before.id_exists);
    assert!(!before.covered);
    assert_eq!(before.id_category_count, Some(1));

    store
        .set_categories_audited(
            "oauth:anthropic",
            SetCategoryMode::Add,
            &["custom-team".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    let by_category = store
        .evaluate_scoped_coverage(
            "reserved",
            "broca",
            "oauth:anthropic",
            GrantOperation::Read,
            &crate::store::DeclaredGrantSet::empty(),
        )
        .unwrap();
    assert!(by_category.covered && by_category.id_exists);
    assert_eq!(by_category.id_category_count, Some(2));

    grant(SelectorKind::Exact, "oauth:openai");
    add_remote(&store, "oauth:openai");
    store
        .set_categories_audited(
            "oauth:openai",
            SetCategoryMode::Set,
            &[],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    assert!(store
        .read_grant_covers(
            "reserved",
            "broca",
            "oauth:openai",
            GrantOperation::Read,
            &DeclaredGrantSet::empty()
        )
        .unwrap());

    let unknown = store
        .evaluate_scoped_coverage(
            "reserved",
            "broca",
            "oauth:none",
            GrantOperation::Read,
            &crate::store::DeclaredGrantSet::empty(),
        )
        .unwrap();
    assert!(!unknown.covered && !unknown.id_exists);
}

#[test]
fn reclassify_force_refuses_to_strip_a_category_a_member_grant_reaches() {
    let (_root, store) = rig("federation-reclassify", 207);
    store
        .create_audited(
            "oauth:snowflake",
            &api_record(),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    store
        .set_categories_audited(
            "oauth:snowflake",
            SetCategoryMode::Set,
            &["custom-team".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    store
        .create_member_grant_audited(
            OTHER,
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Category("custom-team".into()),
            "pair-1",
        )
        .unwrap();
    let refused = store
        .reclassify_audited(true, AuditCtx::admin(AuditOp::SetCategory))
        .expect_err("a member grant's category must not be stripped");
    assert!(refused.to_string().contains("custom-team"), "{refused}");
    assert_eq!(
        store.categories("oauth:snowflake").unwrap(),
        ["custom-team"]
    );

    // Control: without the member grant the same call goes through.
    store
        .revoke_member_grant_audited(
            OTHER,
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Category("custom-team".into()),
        )
        .unwrap();
    assert_eq!(
        store
            .reclassify_audited(true, AuditCtx::admin(AuditOp::SetCategory))
            .unwrap(),
        1
    );
}

#[test]
fn pairing_ids_accept_128_bytes_and_refuse_one_byte_over_without_writes() {
    let (_root, store) = rig("federation-pairing-id-boundary", 237);
    let selector = MemberGrantSelector::Exact("oauth:anthropic".into());
    let at_cap = "p".repeat(128);
    assert!(store
        .create_member_grant_audited(OTHER, MemberGrantOperation::RemoteRead, &selector, &at_cap)
        .unwrap());
    let grants = store.list_member_grants().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].pairing_id, at_cap);
    let audit = audit_rows(&store, AuditOp::MemberGrantCreate);
    assert_eq!(audit.len(), 1);

    let refused = store.create_member_grant_audited(
        OTHER,
        MemberGrantOperation::RemoteRead,
        &selector,
        &format!("{at_cap}p"),
    );
    assert!(
        matches!(refused, Err(StoreOpError::Encode(_))),
        "{refused:?}"
    );
    assert_eq!(store.list_member_grants().unwrap(), grants);
    assert_eq!(
        audit_rows(&store, AuditOp::MemberGrantCreate).len(),
        audit.len()
    );
}

#[test]
fn member_grants_are_audited_with_the_member_and_the_stored_pairing_id() {
    let (_root, store) = rig("federation-member-grants", 208);
    let exact = MemberGrantSelector::Exact("oauth:anthropic".into());
    assert!(store
        .create_member_grant_audited(OTHER, MemberGrantOperation::RemoteRead, &exact, "pair-1")
        .unwrap());
    assert!(
        !store
            .create_member_grant_audited(OTHER, MemberGrantOperation::RemoteRead, &exact, "pair-1")
            .unwrap(),
        "re-granting unchanged writes nothing"
    );
    assert!(store
        .create_member_grant_audited(OTHER, MemberGrantOperation::RemoteRead, &exact, "pair-2")
        .unwrap());
    assert!(store
        .create_member_grant_audited(
            OTHER,
            MemberGrantOperation::TransferDeliver,
            &MemberGrantSelector::None,
            "pair-2",
        )
        .unwrap());
    let grants = store.list_member_grants().unwrap();
    assert_eq!(grants.len(), 2);
    assert_eq!(grants[0].selector, exact);
    assert_eq!(
        grants[0].pairing_id, "pair-2",
        "a re-grant replaces the pairing id"
    );

    let created = audit_rows(&store, AuditOp::MemberGrantCreate);
    assert_eq!(created.len(), 3);
    assert_eq!(created[0].actor, OTHER);
    assert_eq!(created[0].credential_id.as_deref(), Some("oauth:anthropic"));
    assert_eq!(
        created[1].payload_hash.as_deref(),
        Some(
            member_grant_payload_hash(MemberGrantOperation::RemoteRead, &exact, "pair-2").as_str()
        )
    );
    assert_eq!(created[2].credential_id, None);

    store
        .revoke_member_grant_audited(OTHER, MemberGrantOperation::RemoteRead, &exact)
        .unwrap();
    let revoked = audit_rows(&store, AuditOp::MemberGrantRevoke);
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].actor, OTHER);
    assert_eq!(revoked[0].payload_hash, created[1].payload_hash);
    assert!(matches!(
        store.revoke_member_grant_audited(OTHER, MemberGrantOperation::RemoteRead, &exact),
        Err(StoreOpError::NotFound)
    ));

    // Shapes the table cannot hold are refused before any write.
    for (member, operation, selector, pairing) in [
        (
            "fed-phone:x",
            MemberGrantOperation::RemoteRead,
            exact.clone(),
            "p",
        ),
        (
            OTHER,
            MemberGrantOperation::RemoteRead,
            MemberGrantSelector::None,
            "p",
        ),
        (
            OTHER,
            MemberGrantOperation::TransferDeliver,
            exact.clone(),
            "p",
        ),
        (
            OTHER,
            MemberGrantOperation::RemoteRead,
            MemberGrantSelector::Category("Bad!".into()),
            "p",
        ),
        (OTHER, MemberGrantOperation::RemoteRead, exact.clone(), ""),
    ] {
        assert!(
            store
                .create_member_grant_audited(member, operation, &selector, pairing)
                .is_err(),
            "{member} {operation:?} {selector:?} {pairing:?}"
        );
    }
    assert_eq!(audit_rows(&store, AuditOp::MemberGrantCreate).len(), 3);
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

/// Every `member_grants` column of every row, read raw so a value the store API would
/// not surface (the creation time) is compared too.
fn member_grant_rows(store: &EncryptedStore) -> Vec<(String, String, String, String, String, i64)> {
    store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT member_id, operation, selector_kind, selector, pairing_id, created_at_ms \
                 FROM member_grants ORDER BY member_id, operation, selector_kind, selector",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

/// Insert one `member_grants` row directly, skipping the store's shape check, so the
/// table's own CHECK constraints are what accept or refuse it.
fn raw_member_grant_insert(
    store: &EncryptedStore,
    member: &str,
    operation: &str,
    kind: &str,
    selector: &str,
) -> bool {
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO member_grants \
                 (member_id, operation, selector_kind, selector, pairing_id, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, 'pair-raw', 1)",
                rusqlite::params![member, operation, kind, selector],
            )
        })
        .is_ok()
}

/// The migration admitting `secret_use` rebuilds `member_grants`. A store upgraded
/// across it keeps every `remote_read` and `transfer_deliver` row exactly, pairing id
/// and creation time included. Afterwards a selector-free `secret_use` grant is stored
/// and listed, and `secret_use` with an exact or category selector is refused both by
/// the store and by the table itself.
#[test]
fn the_secret_use_migration_keeps_member_grants_and_admits_only_selector_free_secret_use() {
    assert_eq!(SECRET_USE_MEMBER_GRANT_SCHEMA_VERSION, 29);
    let (_root, sqlite) = sqlite("federation-member-grant-secret-use", 244);
    migrate_through_for_test(&sqlite, SECRET_USE_MEMBER_GRANT_SCHEMA_VERSION - 1).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([244; 32])).unwrap();
    let exact = MemberGrantSelector::Exact("oauth:anthropic".into());
    let category = MemberGrantSelector::Category("llm-provider".into());
    for (member, operation, selector, pairing) in [
        (OTHER, MemberGrantOperation::RemoteRead, &exact, "pair-1"),
        (OTHER, MemberGrantOperation::RemoteRead, &category, "pair-1"),
        (
            OTHER,
            MemberGrantOperation::TransferDeliver,
            &MemberGrantSelector::None,
            "pair-1",
        ),
        (
            HOME,
            MemberGrantOperation::TransferDeliver,
            &MemberGrantSelector::None,
            "pair-2",
        ),
    ] {
        assert!(store
            .create_member_grant_audited(member, operation, selector, pairing)
            .unwrap());
    }
    // One row with a creation time no clock would give, so a copy that re-stamped it
    // would show.
    assert!(raw_member_grant_insert(
        &store,
        HOME,
        "remote_read",
        "exact",
        "apikey:zai"
    ));
    // Before the migration the table refuses the new operation outright.
    assert!(!raw_member_grant_insert(
        &store,
        OTHER,
        "secret_use",
        "none",
        ""
    ));
    let before = member_grant_rows(&store);
    assert_eq!(before.len(), 5);
    let listed_before = store.list_member_grants().unwrap();
    let audit_before = store.read_audit(None).unwrap();

    EncryptedStore::migrate(&store.store).unwrap();

    assert_eq!(
        store.store.with_conn(read_schema_version).unwrap(),
        newest_migration_version()
    );
    assert_eq!(member_grant_rows(&store), before);
    assert_eq!(store.list_member_grants().unwrap(), listed_before);
    assert_eq!(store.read_audit(None).unwrap(), audit_before);

    // A selector-free grant is stored with the member's pairing id and read back.
    assert!(store
        .create_member_grant_audited(
            OTHER,
            MemberGrantOperation::SecretUse,
            &MemberGrantSelector::None,
            "pair-1",
        )
        .unwrap());
    let secret_use: Vec<_> = store
        .list_member_grants()
        .unwrap()
        .into_iter()
        .filter(|grant| grant.operation == MemberGrantOperation::SecretUse)
        .collect();
    assert_eq!(secret_use.len(), 1);
    assert_eq!(secret_use[0].member_id, OTHER);
    assert_eq!(secret_use[0].selector, MemberGrantSelector::None);
    assert_eq!(secret_use[0].pairing_id, "pair-1");
    let created = audit_rows(&store, AuditOp::MemberGrantCreate);
    assert_eq!(
        created.last().unwrap().payload_hash.as_deref(),
        Some(
            member_grant_payload_hash(
                MemberGrantOperation::SecretUse,
                &MemberGrantSelector::None,
                "pair-1"
            )
            .as_str()
        )
    );

    // With a selector it is refused by the store, before any write or audit row.
    let rows_with_secret_use = member_grant_rows(&store);
    for selector in [&exact, &category] {
        assert!(
            matches!(
                store.create_member_grant_audited(
                    OTHER,
                    MemberGrantOperation::SecretUse,
                    selector,
                    "pair-1"
                ),
                Err(StoreOpError::Encode(_))
            ),
            "{selector:?}"
        );
    }
    assert_eq!(member_grant_rows(&store), rows_with_secret_use);
    assert_eq!(
        audit_rows(&store, AuditOp::MemberGrantCreate).len(),
        created.len()
    );

    // And by the table, for a writer that skips the store's check. `none` stays
    // invalid for `remote_read`, and a selector stays invalid for `transfer_deliver`.
    for (operation, kind, selector) in [
        ("secret_use", "exact", "oauth:other"),
        ("secret_use", "category", "other-category"),
        ("remote_read", "none", ""),
        ("transfer_deliver", "exact", "oauth:other"),
    ] {
        assert!(
            !raw_member_grant_insert(&store, HOME, operation, kind, selector),
            "{operation} {kind}"
        );
    }
    assert!(raw_member_grant_insert(
        &store,
        HOME,
        "secret_use",
        "none",
        ""
    ));
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

/// The gate and the self id are read from the store on every call, so the admin op's
/// write is visible at once; each change writes exactly one audit row.
#[test]
fn gate_and_self_id_are_read_live_and_written_only_through_audited_admin_ops() {
    let (_root, store) = rig("federation-settings", 209);
    assert!(
        !store.federation_member_mapping().unwrap(),
        "the gate defaults off"
    );
    assert_eq!(store.federation_self_member().unwrap(), None);

    let gate = |enabled| {
        apply(
            &store,
            AdminOpBody::FederationGateSet {
                v: ADMIN_OP_SCHEMA_V2,
                enabled,
            },
            ACTOR,
            crate::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap()
    };
    assert_eq!(gate(true)["changed"], true);
    assert!(store.federation_member_mapping().unwrap());
    assert_eq!(gate(true)["changed"], false);
    assert_eq!(gate(false)["changed"], true);
    assert!(!store.federation_member_mapping().unwrap());
    let gate_rows = audit_rows(&store, AuditOp::FederationGateSet);
    assert_eq!(gate_rows.len(), 2);
    assert_eq!(gate_rows[0].credential_id, None);
    assert_eq!(gate_rows[0].actor, ACTOR);
    assert!(gate_rows[0].alarm);
    assert_eq!(
        gate_rows[0].payload_hash.as_deref(),
        Some(federation_gate_payload_hash(true).as_str())
    );
    assert_eq!(
        gate_rows[1].payload_hash.as_deref(),
        Some(federation_gate_payload_hash(false).as_str())
    );

    // The self id is set only on the live daemon, which first checks it against the id
    // callosum computes for this computer. `apply` (the offline lease path) refuses the
    // op before writing anything, valid id or not.
    for member in ["fed-computer:NOTHEX", HOME] {
        let refused = apply(
            &store,
            AdminOpBody::FederationSelfSet {
                v: ADMIN_OP_SCHEMA_V2,
                member: member.into(),
            },
            ACTOR,
            crate::admin_approval::ApprovalContext::Exempt,
        );
        assert!(
            matches!(&refused, Err(StoreOpError::Encode(message))
                if message.starts_with(crate::admin_ops::FEDERATION_REQUIRES_DAEMON)),
            "{refused:?}"
        );
    }
    assert_eq!(store.federation_self_member().unwrap(), None);
    assert!(audit_rows(&store, AuditOp::FederationSelfSet).is_empty());

    // The store write the daemon makes after that check validates and audits.
    let refused = store.set_federation_self_member_audited(
        "fed-computer:NOTHEX",
        AuditCtx::route_admin(AuditOp::FederationSelfSet, ACTOR),
    );
    assert!(
        matches!(refused, Err(StoreOpError::InvalidMemberId)),
        "{refused:?}"
    );
    assert_eq!(store.federation_self_member().unwrap(), None);
    assert!(audit_rows(&store, AuditOp::FederationSelfSet).is_empty());

    for member in [HOME, OTHER] {
        store
            .set_federation_self_member_audited(
                member,
                AuditCtx::route_admin(AuditOp::FederationSelfSet, ACTOR),
            )
            .unwrap();
        assert_eq!(
            store.federation_self_member().unwrap().as_deref(),
            Some(member)
        );
    }
    let self_rows = audit_rows(&store, AuditOp::FederationSelfSet);
    assert_eq!(self_rows.len(), 2);
    assert_eq!(self_rows[1].credential_id, None);
    assert_eq!(self_rows[1].actor, ACTOR);
    assert_eq!(
        self_rows[1].payload_hash.as_deref(),
        Some(federation_self_payload_hash(OTHER).as_str())
    );
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

/// A damaged gate row reads as off, never on.
#[test]
fn an_unrecognised_gate_value_reads_as_off() {
    let (_root, store) = rig("federation-gate-damage", 210);
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, 'yes', 0)",
                [crate::federation::MEMBER_MAPPING_SETTING],
            )
        })
        .unwrap();
    assert!(!store.federation_member_mapping().unwrap());
}

/// A store from before federation reads every federation fact as unset, so a newer
/// CLI reading it without the lease does not fail.
#[test]
fn a_release_1_store_reads_federation_state_as_empty() {
    let (_root, sqlite) = sqlite("federation-behind", 211);
    migrate_through_for_test(&sqlite, VAULT_RELEASE_1_SCHEMA_VERSION).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([211; 32])).unwrap();
    assert!(!store.federation_member_mapping().unwrap());
    assert_eq!(store.federation_self_member().unwrap(), None);
    assert!(store.list_remote_records().unwrap().is_empty());
    assert!(store.remote_record("oauth:anthropic").unwrap().is_none());
    assert!(store.list_member_grants().unwrap().is_empty());
    assert!(store.categories("oauth:anthropic").unwrap().is_empty());
    assert!(store.provider_ids("oauth:anthropic").unwrap().is_empty());
}

#[test]
fn first_use_names_a_member_principal_by_its_member_id() {
    let (_root, store) = rig("federation-first-use", 212);
    store
        .record_scoped_first_use_by(
            "oauth:anthropic",
            AuthEventPrincipal::Member(OTHER),
            GrantOperation::Read,
        )
        .unwrap();
    let principal: (String, String) = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT principal_kind, principal_id FROM auth_events WHERE credential_id = 'oauth:anthropic'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .unwrap();
    assert_eq!(principal, ("member".to_string(), OTHER.to_string()));
}

// ---------------------------------------------------------------------------------
// remote_issue: one audit row per (member, credential, version, material)
// ---------------------------------------------------------------------------------

const ISSUED_ID: &str = "oauth:anthropic:issued";

fn seen_rows(store: &EncryptedStore, id: &str) -> i64 {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM remote_issue_seen WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )
        })
        .unwrap()
}

/// The version and stored-bytes digest a serving read would hand the issuer.
fn served(store: &EncryptedStore, id: &str) -> (u64, String) {
    let read = store.get_with_stale_pending_and_digest(id).expect("read");
    (read.record.record_version, read.stored_digest_hex)
}

#[test]
fn a_remote_issue_whose_version_or_material_changed_writes_nothing() {
    let (_root, store) = rig("federation-issue-mismatch", 213);
    store.create(ISSUED_ID, &oauth_record()).expect("create");
    let (version, digest) = served(&store, ISSUED_ID);

    // The version moved on since the serving read.
    let wrong_version = store.record_remote_issue_audited(OTHER, ISSUED_ID, version + 1, &digest);
    assert!(
        matches!(wrong_version, Err(StoreOpError::CasMismatch)),
        "a version mismatch releases nothing: {wrong_version:?}"
    );
    // Same version number, different stored bytes: the shape of a delete and re-create.
    let other_digest = "0".repeat(64);
    let wrong_material =
        store.record_remote_issue_audited(OTHER, ISSUED_ID, version, &other_digest);
    assert!(
        matches!(wrong_material, Err(StoreOpError::CasMismatch)),
        "a digest mismatch releases nothing: {wrong_material:?}"
    );
    // A record that no longer exists.
    let gone = store.record_remote_issue_audited(OTHER, "oauth:anthropic:gone", 1, &digest);
    assert!(matches!(gone, Err(StoreOpError::CasMismatch)), "{gone:?}");

    assert_eq!(seen_rows(&store, ISSUED_ID), 0, "no seen row on a mismatch");
    assert!(
        audit_rows(&store, AuditOp::RemoteIssue).is_empty(),
        "no audit row on a mismatch"
    );

    // The control: the matching tuple does record, so the refusals above were the
    // check and not a broken writer.
    assert!(store
        .record_remote_issue_audited(OTHER, ISSUED_ID, version, &digest)
        .unwrap());
    assert_eq!(seen_rows(&store, ISSUED_ID), 1);
}

#[test]
fn a_remote_issue_is_audited_once_per_material_across_a_reopen() {
    let (root, store) = rig("federation-issue-once", 214);
    store.create(ISSUED_ID, &oauth_record()).expect("create");
    let (version, digest) = served(&store, ISSUED_ID);

    assert!(store
        .record_remote_issue_audited(OTHER, ISSUED_ID, version, &digest)
        .unwrap());
    assert!(
        !store
            .record_remote_issue_audited(OTHER, ISSUED_ID, version, &digest)
            .unwrap(),
        "a repeat of the same tuple writes nothing"
    );
    let rows = audit_rows(&store, AuditOp::RemoteIssue);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].credential_id.as_deref(), Some(ISSUED_ID));
    assert_eq!(rows[0].actor, OTHER);
    assert_eq!(
        rows[0].payload_hash.as_deref(),
        Some(crate::federation::remote_issue_payload_hash(ISSUED_ID, version).as_str())
    );
    // Another member is a separate tuple.
    assert!(store
        .record_remote_issue_audited(HOME, ISSUED_ID, version, &digest)
        .unwrap());
    drop(store);

    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = cortexkit_store::open_sqlite(&descriptor).expect("reopen sqlite");
    let store =
        EncryptedStore::open(sqlite, MasterKey::from_bytes([214; 32])).expect("reopen store");
    assert!(
        !store
            .record_remote_issue_audited(OTHER, ISSUED_ID, version, &digest)
            .unwrap(),
        "a restart appends nothing"
    );
    assert_eq!(audit_rows(&store, AuditOp::RemoteIssue).len(), 2);
    assert!(store.verify_audit_chain().is_ok());
}

#[test]
fn removing_a_credential_deletes_its_remote_issue_seen_rows() {
    let (_root, store) = rig("federation-issue-remove", 215);
    store.create(ISSUED_ID, &oauth_record()).expect("create");
    store
        .create("oauth:anthropic:kept", &oauth_record())
        .expect("create");
    for id in [ISSUED_ID, "oauth:anthropic:kept"] {
        let (version, digest) = served(&store, id);
        store
            .record_remote_issue_audited(OTHER, id, version, &digest)
            .unwrap();
    }
    assert_eq!(seen_rows(&store, ISSUED_ID), 1);

    store
        .remove_audited(ISSUED_ID, AuditCtx::admin(AuditOp::Remove))
        .expect("remove");
    assert_eq!(seen_rows(&store, ISSUED_ID), 0, "the removed id's rows go");
    assert_eq!(
        seen_rows(&store, "oauth:anthropic:kept"),
        1,
        "another credential's rows stay"
    );

    // A re-created record restarts at version 1 and is audited afresh.
    store.create(ISSUED_ID, &oauth_record()).expect("re-create");
    let (version, digest) = served(&store, ISSUED_ID);
    assert!(store
        .record_remote_issue_audited(OTHER, ISSUED_ID, version, &digest)
        .unwrap());
}

// ---------------------------------------------------------------------------------
// Writes a requester makes after a fetch
// ---------------------------------------------------------------------------------

#[test]
fn fetch_outcomes_accept_64_bytes_and_refuse_one_byte_over_without_writes() {
    use crate::federation::RemoteRecordWrite;
    let (_root, store) = rig("federation-fetch-outcome-boundary", 238);
    let record = add_remote(&store, "oauth:anthropic");
    let (id, inc) = ("oauth:anthropic", record.incarnation.as_str());
    let at_cap = "a".repeat(64);
    assert_eq!(
        store
            .remote_record_note_fetch_outcome(id, inc, &at_cap)
            .unwrap(),
        RemoteRecordWrite::Changed
    );
    assert_eq!(
        store
            .remote_record_apply_home_state(id, inc, RemoteHomeState::NeedsReauth, &at_cap)
            .unwrap(),
        RemoteRecordWrite::Changed
    );
    let kept = store.remote_record(id).unwrap().unwrap();
    assert_eq!(kept.last_fetch_outcome.as_deref(), Some(at_cap.as_str()));
    assert_eq!(kept.last_home_error.as_deref(), Some(at_cap.as_str()));

    let over_cap = format!("{at_cap}a");
    let refused = store.remote_record_note_fetch_outcome(id, inc, &over_cap);
    assert!(
        matches!(refused, Err(StoreOpError::Encode(_))),
        "{refused:?}"
    );
    let refused =
        store.remote_record_apply_home_state(id, inc, RemoteHomeState::Corrupt, &over_cap);
    assert!(
        matches!(refused, Err(StoreOpError::Encode(_))),
        "{refused:?}"
    );
    assert_eq!(store.remote_record(id).unwrap().unwrap(), kept);
}

fn success_at(version: u64, recheck_pending: bool) -> crate::federation::RemoteHomeSuccess {
    crate::federation::RemoteHomeSuccess {
        home_version: version,
        refresh_adapter: Some("anthropic".to_string()),
        detected_plan: None,
        identity: RecordIdentity {
            account_id: Some(format!("acct-v{version}")),
            email: None,
            org_name: None,
            ..Default::default()
        },
        recheck_pending,
    }
}

/// A reply fetched for an earlier `remote add` of the same id must never land on the
/// record that replaced it: every post-fetch write names the incarnation it was
/// fetched under, and a write under an old one changes nothing.
#[test]
fn a_write_under_an_old_incarnation_changes_nothing() {
    use crate::federation::RemoteRecordWrite;
    let (_root, store) = rig("federation-remote-stale-incarnation", 216);
    let old = add_remote(&store, "oauth:anthropic");
    store.remote_remove_audited("oauth:anthropic").unwrap();
    let new = add_remote(&store, "oauth:anthropic");
    assert_ne!(old.incarnation, new.incarnation);

    let id = "oauth:anthropic";
    let stale = old.incarnation.as_str();
    assert_eq!(
        store
            .remote_record_note_fetch_outcome(id, stale, "home_unreachable")
            .unwrap(),
        RemoteRecordWrite::StaleIncarnation
    );
    assert_eq!(
        store
            .remote_record_apply_success(id, stale, &success_at(9, false))
            .unwrap(),
        RemoteRecordWrite::StaleIncarnation
    );
    assert_eq!(
        store
            .remote_record_apply_home_state(id, stale, RemoteHomeState::NeedsReauth, "not_found")
            .unwrap(),
        RemoteRecordWrite::StaleIncarnation
    );
    assert_eq!(
        store
            .remote_record_raise_reported_version(id, stale, 9)
            .unwrap(),
        RemoteRecordWrite::StaleIncarnation
    );
    assert_eq!(
        store.remote_record(id).unwrap().unwrap(),
        new,
        "the re-added record is untouched by writes under the old incarnation"
    );

    // A removed id has no incarnation at all.
    store.remote_remove_audited(id).unwrap();
    assert_eq!(
        store
            .remote_record_note_fetch_outcome(id, &new.incarnation, "ok")
            .unwrap(),
        RemoteRecordWrite::StaleIncarnation
    );
}

#[test]
fn a_transport_failure_outcome_leaves_the_authoritative_state_and_error() {
    use crate::federation::RemoteRecordWrite;
    let (_root, store) = rig("federation-remote-outcome-only", 217);
    let record = add_remote(&store, "oauth:anthropic");
    let (id, inc) = ("oauth:anthropic", record.incarnation.as_str());
    assert_eq!(
        store
            .remote_record_apply_home_state(id, inc, RemoteHomeState::NeedsReauth, "not_found")
            .unwrap(),
        RemoteRecordWrite::Changed
    );
    assert_eq!(
        store
            .remote_record_note_fetch_outcome(id, inc, "home_unreachable")
            .unwrap(),
        RemoteRecordWrite::Changed
    );
    let after = store.remote_record(id).unwrap().unwrap();
    assert_eq!(after.last_home_state, RemoteHomeState::NeedsReauth);
    assert_eq!(after.last_home_error.as_deref(), Some("not_found"));
    assert_eq!(
        after.last_fetch_outcome.as_deref(),
        Some("home_unreachable")
    );
    assert_eq!(after.last_home_version, record.last_home_version);
    assert_eq!(after.identity, record.identity);

    // The same outcome again writes nothing.
    assert_eq!(
        store
            .remote_record_note_fetch_outcome(id, inc, "home_unreachable")
            .unwrap(),
        RemoteRecordWrite::Unchanged
    );
    // An outcome is a code, never a peer's text.
    assert!(store
        .remote_record_note_fetch_outcome(id, inc, "Home said: no")
        .is_err());
    // Only a served token makes a record active.
    assert!(store
        .remote_record_apply_home_state(id, inc, RemoteHomeState::Active, "ok")
        .is_err());
}

#[test]
fn reported_version_never_moves_backwards() {
    use crate::federation::RemoteRecordWrite;
    let (_root, store) = rig("federation-remote-reported", 218);
    let record = add_remote(&store, "oauth:anthropic");
    let (id, inc) = ("oauth:anthropic", record.incarnation.as_str());
    let reported =
        |store: &EncryptedStore| store.remote_record(id).unwrap().unwrap().reported_version;

    assert_eq!(
        store
            .remote_record_raise_reported_version(id, inc, 5)
            .unwrap(),
        RemoteRecordWrite::Changed
    );
    assert_eq!(
        store
            .remote_record_raise_reported_version(id, inc, 3)
            .unwrap(),
        RemoteRecordWrite::Unchanged,
        "a delayed older report does not lower it"
    );
    assert_eq!(reported(&store), Some(5));
    assert_eq!(
        store
            .remote_record_raise_reported_version(id, inc, 5)
            .unwrap(),
        RemoteRecordWrite::Unchanged
    );
    assert_eq!(
        store
            .remote_record_raise_reported_version(id, inc, 7)
            .unwrap(),
        RemoteRecordWrite::Changed
    );
    assert_eq!(reported(&store), Some(7));
}

/// A success clears an unresolved report unless the home is still holding that report
/// back (same or lower version, with `recheck_in_ms`); a re-create always clears it.
#[test]
fn a_success_resolves_a_report_unless_the_home_is_still_holding_it_back() {
    use crate::federation::RemoteRecordWrite;
    let (_root, store) = rig("federation-remote-success", 219);
    let record = add_remote(&store, "oauth:anthropic");
    let (id, inc) = ("oauth:anthropic", record.incarnation.as_str());
    let now = |store: &EncryptedStore| store.remote_record(id).unwrap().unwrap();
    assert_eq!(record.last_home_version, 4);

    store
        .remote_record_raise_reported_version(id, inc, 4)
        .unwrap();
    assert_eq!(
        store
            .remote_record_apply_success(id, inc, &success_at(4, true))
            .unwrap(),
        RemoteRecordWrite::Changed
    );
    let held = now(&store);
    assert_eq!(
        held.reported_version,
        Some(4),
        "same version with recheck keeps it"
    );
    assert_eq!(held.identity.account_id.as_deref(), Some("acct-v4"));
    assert_eq!(
        held.detected_plan, None,
        "home-owned fields follow the reply"
    );
    assert_eq!(
        store
            .remote_record_apply_success(id, inc, &success_at(4, true))
            .unwrap(),
        RemoteRecordWrite::Unchanged,
        "an identical reply writes nothing"
    );

    store
        .remote_record_apply_success(id, inc, &success_at(4, false))
        .unwrap();
    assert_eq!(now(&store).reported_version, None, "no recheck resolves it");

    store
        .remote_record_raise_reported_version(id, inc, 4)
        .unwrap();
    store
        .remote_record_apply_success(id, inc, &success_at(5, true))
        .unwrap();
    assert_eq!(
        now(&store).reported_version,
        None,
        "a newer version resolves it"
    );
    assert_eq!(now(&store).last_home_version, 5);

    store
        .remote_record_raise_reported_version(id, inc, 5)
        .unwrap();
    store
        .remote_record_apply_success(id, inc, &success_at(1, true))
        .unwrap();
    let recreated = now(&store);
    assert_eq!(
        recreated.reported_version, None,
        "a home re-create resolves it"
    );
    assert_eq!(
        recreated.last_home_version, 1,
        "a re-create replaces the version"
    );

    store
        .remote_record_apply_home_state(id, inc, RemoteHomeState::NeedsReauth, "needs_reauth")
        .unwrap();
    store
        .remote_record_raise_reported_version(id, inc, 1)
        .unwrap();
    store
        .remote_record_apply_home_state(id, inc, RemoteHomeState::Corrupt, "corrupt")
        .unwrap();
    assert_eq!(
        now(&store).reported_version,
        None,
        "an authoritative non-success resolves it"
    );
    store
        .remote_record_apply_success(id, inc, &success_at(2, false))
        .unwrap();
    let restored = now(&store);
    assert_eq!(restored.last_home_state, RemoteHomeState::Active);
    assert_eq!(restored.last_home_error, None);
}

#[test]
fn the_remote_inventory_carries_this_vaults_own_metadata() {
    let (_root, store) = rig("federation-remote-inventory", 220);
    add_remote(&store, "oauth:anthropic");
    store
        .set_providers_audited(
            "oauth:anthropic",
            SetProvidersMode::Set,
            &["anthropic".into()],
            AuditCtx::route_admin(AuditOp::SetProviders, ACTOR),
        )
        .unwrap();
    store
        .set_plan_audited(
            "oauth:anthropic",
            Some("max_5x"),
            AuditCtx::route_admin(AuditOp::SetPlan, ACTOR),
        )
        .unwrap();
    let rows = store.remote_inventory().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record.credential_id, "oauth:anthropic");
    assert_eq!(rows[0].categories, vec!["llm-provider".to_string()]);
    assert_eq!(rows[0].provider_ids, vec!["anthropic".to_string()]);
    assert_eq!(rows[0].plan_tier.as_deref(), Some("max_5x"));
}

// ---------------------------------------------------------------------------------
// Sealed static-key transfers
// ---------------------------------------------------------------------------------

const TRANSFER_ID: &str = "0123456789abcdef0123456789abcdef";
const TRANSFER_ID_2: &str = "fedcba9876543210fedcba9876543210";

fn sealed(tag: u8) -> crate::federation::SealedTransfer {
    crate::federation::SealedTransfer {
        enc: vec![tag; 32],
        ciphertext: vec![tag.wrapping_add(1); 48],
        aad: format!("{{\"tag\":{tag}}}").into_bytes(),
    }
}

fn reopen(root: &crate::test_support::TestTempDir, seed: u8) -> EncryptedStore {
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = cortexkit_store::open_sqlite(&descriptor).expect("reopen sqlite");
    EncryptedStore::open(sqlite, MasterKey::from_bytes([seed; 32])).expect("reopen store")
}

fn new_outgoing(transfer_id: &str, tag: u8) -> crate::federation::NewOutgoingTransfer {
    crate::federation::NewOutgoingTransfer {
        transfer_id: transfer_id.to_string(),
        receiver_member: OTHER.to_string(),
        credential_id: "apikey:openai".to_string(),
        sealed: sealed(tag),
        created_at_ms: 1_000,
    }
}

fn new_incoming(
    sender: &str,
    transfer_id: &str,
    tag: u8,
) -> crate::federation::NewIncomingTransfer {
    crate::federation::NewIncomingTransfer {
        sender_member: sender.to_string(),
        transfer_id: transfer_id.to_string(),
        credential_id: "apikey:openai".to_string(),
        kind: "api_key".to_string(),
        categories: vec!["llm-provider".to_string()],
        size_bytes: 100,
        sealed: sealed(tag),
        received_at_ms: 1_000,
    }
}

/// A distinct 32-hex transfer id per index.
fn transfer_id(index: u8) -> String {
    format!("{:032x}", 0x1000 + u32::from(index))
}

fn acceptance(
    transfer_id: &str,
    tag: u8,
    provider_ids: Vec<String>,
) -> crate::federation::TransferAcceptance {
    let mut record = api_record();
    record.source = "transfer".to_string();
    crate::federation::TransferAcceptance {
        sender_member: HOME.to_string(),
        transfer_id: transfer_id.to_string(),
        body_hash: sealed(tag).body_hash(),
        credential_id: "apikey:openai".to_string(),
        record,
        categories: vec!["ops-secrets".to_string()],
        provider_ids,
        replace: false,
    }
}

#[test]
fn stored_reply_codes_accept_64_bytes_and_refuse_65() {
    let (_root, store) = rig("stored-reply-code", 231);
    store
        .commit_outgoing_transfer_audited(&new_outgoing(TRANSFER_ID, 5))
        .unwrap();
    let code = "a".repeat(64);
    assert!(store
        .note_outgoing_transfer_attempt(TRANSFER_ID, &code, 10)
        .unwrap());
    let before = store.outgoing_transfer(TRANSFER_ID).unwrap().unwrap();
    assert_eq!(before.last_reply_code.as_deref(), Some(code.as_str()));
    assert!(matches!(
        store.note_outgoing_transfer_attempt(TRANSFER_ID, &"a".repeat(65), 11),
        Err(StoreOpError::Encode(_))
    ));
    assert_eq!(
        store.outgoing_transfer(TRANSFER_ID).unwrap().unwrap(),
        before
    );
}

/// A crash between the outgoing commit and the delivery: the reopened store still holds
/// the row with exactly the sealed bytes committed, so `--resume` re-sends them, and
/// exactly one `transfer_out` row records the send.
#[test]
fn a_crash_after_the_outgoing_commit_leaves_the_identical_bytes_for_resume() {
    let label = "federation-outgoing-crash";
    let (root, store) = rig(label, 231);
    let committed = store
        .commit_outgoing_transfer_audited(&new_outgoing(TRANSFER_ID, 5))
        .expect("commit");
    drop(store);

    let store = reopen(&root, 231);
    let row = store
        .outgoing_transfer(TRANSFER_ID)
        .unwrap()
        .expect("the committed row survives the crash");
    assert_eq!(
        row.sealed,
        sealed(5),
        "resume must find the exact sealed bytes"
    );
    assert_eq!(row.body_hash, sealed(5).body_hash());
    assert_eq!(row, committed);
    assert_eq!(row.state, crate::federation::OutgoingTransferState::Pending);
    assert_eq!(
        row.expires_at_ms,
        1_000 + crate::federation::TRANSFER_RETENTION_MS
    );
    let out = audit_rows(&store, AuditOp::TransferOut);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].credential_id.as_deref(), Some("apikey:openai"));
    assert_eq!(out[0].actor, OTHER, "transfer_out names the receiver");
    assert_eq!(
        out[0].payload_hash.as_deref(),
        Some(
            crate::federation::transfer_payload_hash(TRANSFER_ID, &sealed(5).body_hash())
                .unwrap()
                .as_str()
        )
    );
    assert!(store.verify_audit_chain().is_ok());
}

/// A resume delivers the sealed value again, so it must not outlive that value here.
#[test]
fn deleting_or_replacing_a_credential_ends_its_open_transfers_and_no_other() {
    use crate::federation::{OutgoingTransferState, REJECT_CREDENTIAL_CHANGED};
    const ID: &str = "apikey:openai";
    const COOKIE: &str = "cookie:x.test:work";
    const OWNER: &str = "reserved:browser-cookies";
    let value = |kind, value: &[u8]| VaultRecord::new_static(kind, "test", value.to_vec(), None);
    let key = |bytes: &[u8]| value(CredentialKind::ApiKey, bytes);
    let cookie = |store: &EncryptedStore, value: &str| {
        store
            .deposit_cookie(
                COOKIE,
                &crate::secret::Secret::new(value.to_owned()),
                "consent",
                None,
                OWNER,
            )
            .unwrap();
    };
    type Change<'a> = &'a dyn Fn(&EncryptedStore);
    let changes: [(&str, &str, bool, Change<'_>); 8] = [
        ("delete", ID, true, &|store| {
            store
                .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
        }),
        ("replace", ID, true, &|store| {
            store
                .overwrite_unconditional_audited(
                    ID,
                    &key(b"new"),
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap();
        }),
        ("the same value again", ID, false, &|store| {
            store
                .overwrite_unconditional_audited(
                    ID,
                    &key(b"old"),
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap();
        }),
        ("compare and set", ID, true, &|store| {
            store
                .overwrite_cas_audited(
                    ID,
                    &key(b"new"),
                    &payload_hash(b"old"),
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap();
        }),
        ("accept a transfer", ID, true, &|store| {
            store
                .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 7))
                .unwrap();
            let mut accepted = acceptance(TRANSFER_ID, 7, vec![]);
            accepted.replace = true;
            store.accept_incoming_transfer_audited(&accepted).unwrap();
        }),
        ("another key", ID, false, &|store| {
            store.create("apikey:other", &key(b"other")).unwrap();
            store
                .remove_audited("apikey:other", AuditCtx::admin(AuditOp::Remove))
                .unwrap();
        }),
        ("deposit a new cookie", COOKIE, true, &|store| {
            cookie(store, "new")
        }),
        ("deposit the same cookie", COOKIE, false, &|store| {
            cookie(store, "old")
        }),
    ];
    for (index, (what, id, ends, change)) in changes.into_iter().enumerate() {
        let (_root, store) = rig(&format!("transfer-ended-{index}"), 240);
        if id == COOKIE {
            cookie(&store, "old");
        } else {
            store.create(ID, &key(b"old")).unwrap();
        }
        let mut open = new_outgoing(TRANSFER_ID_2, 5);
        open.credential_id = id.into();
        store.commit_outgoing_transfer_audited(&open).unwrap();
        change(&store);
        let row = store.outgoing_transfer(TRANSFER_ID_2).unwrap().unwrap();
        let rejects = audit_rows(&store, AuditOp::TransferReject);
        if ends {
            assert_eq!(row.state, OutgoingTransferState::Abandoned, "{what}");
            assert_eq!(rejects.len(), 1, "{what}");
            assert_eq!(rejects[0].credential_id.as_deref(), Some(id), "{what}");
            assert_eq!(rejects[0].actor, OTHER, "{what}: the receiver");
            assert_eq!(
                rejects[0].payload_hash,
                Some(
                    crate::federation::transfer_reject_payload_hash(
                        TRANSFER_ID_2,
                        REJECT_CREDENTIAL_CHANGED
                    )
                    .unwrap()
                ),
                "{what}"
            );
        } else {
            assert_eq!(row.state, OutgoingTransferState::Pending, "{what}");
            assert!(rejects.is_empty(), "{what}");
        }
        assert_eq!(store.verify_audit_chain().unwrap(), None, "{what}");
    }
}

/// Send commits before delivery: the outgoing row and `transfer_out` commit together or
/// not at all. A fault between the two leaves neither, so nothing is ever sent for it.
#[test]
fn a_fault_between_the_outgoing_row_and_transfer_out_leaves_neither() {
    let (_root, store) = rig("federation-outgoing-fault", 232);
    let fault = || true;
    let result =
        store.commit_outgoing_transfer_with_fault(&new_outgoing(TRANSFER_ID, 6), Some(&fault));
    assert!(
        result.is_err(),
        "the injected fault fails the commit: {result:?}"
    );
    assert!(store.outgoing_transfer(TRANSFER_ID).unwrap().is_none());
    assert!(store.list_outgoing_transfers().unwrap().is_empty());
    assert!(audit_rows(&store, AuditOp::TransferOut).is_empty());
}

/// Accept writes the record, categories, provider ids, the accepted marker and
/// `transfer_in` in one transaction: a refusal part-way (here a provider id the rules
/// refuse, checked after the record is written) leaves no record, no categories, no
/// provider ids, the transfer still pending with its sealed bytes, and no audit row.
#[test]
fn an_accept_that_fails_part_way_writes_nothing() {
    use super::sync_local::tests::{item_meta, item_value, stop_audit};
    let (_root, store) = rig("federation-accept-partway", 233);
    let name = SyncName::Credential("apikey:openai");
    assert_eq!(
        store
            .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 7))
            .unwrap(),
        crate::federation::IncomingInsert::Inserted
    );
    let result =
        store.accept_incoming_transfer_audited(&acceptance(TRANSFER_ID, 7, vec!["Bad Id".into()]));
    assert!(
        matches!(result, Err(StoreOpError::InvalidProviderId { .. })),
        "{result:?}"
    );
    assert_eq!(local_rows(&store, "apikey:openai"), 0, "no record survives");
    assert!(store.categories("apikey:openai").unwrap().is_empty());
    assert!(store.provider_ids("apikey:openai").unwrap().is_empty());
    let row = store.incoming_transfer(HOME, TRANSFER_ID).unwrap().unwrap();
    assert_eq!(row.state, crate::federation::IncomingTransferState::Pending);
    assert_eq!(row.sealed, Some(sealed(7)));
    assert!(audit_rows(&store, AuditOp::TransferIn).is_empty());

    let accept = || {
        store.accept_incoming_transfer_audited(&acceptance(TRANSFER_ID, 7, vec!["openai".into()]))
    };
    stop_audit(&store, true);
    assert!(accept().is_err());
    assert_eq!(local_rows(&store, "apikey:openai"), 0);
    assert!(item_meta(&store, name).is_none());
    assert_eq!(
        store
            .incoming_transfer(HOME, TRANSFER_ID)
            .unwrap()
            .unwrap()
            .state,
        crate::federation::IncomingTransferState::Pending
    );
    stop_audit(&store, false);

    let outcome = accept().unwrap();
    assert_eq!(
        outcome,
        crate::federation::TransferAcceptOutcome::Accepted {
            record_version: 1,
            pins: Default::default()
        }
    );
    assert_eq!(local_rows(&store, "apikey:openai"), 1);
    assert_eq!(item_meta(&store, name).unwrap().1, 1);
    let value = item_value(&store, name);
    assert!(value["categories"] == serde_json::json!(["ops-secrets"]));
    assert!(value["provider_ids"] == serde_json::json!(["openai"]));
    assert_eq!(
        store.categories("apikey:openai").unwrap(),
        vec!["ops-secrets".to_string()],
        "the body's categories replace the catalog defaults"
    );
    assert_eq!(store.provider_ids("apikey:openai").unwrap(), vec!["openai"]);
    let row = store.incoming_transfer(HOME, TRANSFER_ID).unwrap().unwrap();
    assert_eq!(
        row.state,
        crate::federation::IncomingTransferState::Accepted
    );
    assert!(
        row.sealed.is_none(),
        "an accepted row keeps no sealed bytes"
    );
    let record = store.get("apikey:openai").unwrap();
    assert_eq!(record.source, "transfer");
    let created_by: String = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT created_by FROM credentials WHERE credential_id = 'apikey:openai'",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(created_by, "operator");
    let rows = audit_rows(&store, AuditOp::TransferIn);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].actor, HOME, "transfer_in names the sender");
    // A second accept of the same transfer writes nothing more.
    assert_eq!(
        store
            .accept_incoming_transfer_audited(&acceptance(TRANSFER_ID, 7, vec!["openai".into()]))
            .unwrap(),
        crate::federation::TransferAcceptOutcome::AlreadyDecided(
            crate::federation::IncomingTransferState::Accepted
        )
    );
    assert_eq!(audit_rows(&store, AuditOp::TransferIn).len(), 1);
    assert!(store.verify_audit_chain().is_ok());
}

/// What is accepted has to be the transfer that waits, and so the one that was shown: the same
/// sealed bytes and the same key name. Otherwise a key that nobody looked at would be stored
/// under a decision about another one.
#[test]
fn an_accept_for_other_bytes_or_another_key_than_the_waiting_transfer_writes_nothing() {
    let (_root, store) = rig("federation-accept-shown", 235);
    store
        .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 7))
        .unwrap();
    let shown = || acceptance(TRANSFER_ID, 7, vec![]);
    let mut other_bytes = shown();
    other_bytes.body_hash = sealed(8).body_hash();
    let mut other_key = shown();
    other_key.credential_id = "apikey:openai:another".into();
    for (label, acceptance) in [("other bytes", other_bytes), ("another key", other_key)] {
        let result = store.accept_incoming_transfer_audited(&acceptance);
        assert!(
            matches!(result, Err(StoreOpError::CasMismatch)),
            "{label}: {result:?}"
        );
        assert_eq!(local_rows(&store, &acceptance.credential_id), 0, "{label}");
        let row = store.incoming_transfer(HOME, TRANSFER_ID).unwrap().unwrap();
        assert_eq!(
            row.state,
            crate::federation::IncomingTransferState::Pending,
            "{label}"
        );
        assert_eq!(row.sealed, Some(sealed(7)), "{label}");
        assert!(
            audit_rows(&store, AuditOp::TransferIn).is_empty(),
            "{label}"
        );
    }
    assert!(matches!(
        store.accept_incoming_transfer_audited(&shown()),
        Ok(crate::federation::TransferAcceptOutcome::Accepted { .. })
    ));
}

#[test]
fn media_setting_does_not_change_categories_on_an_incoming_copy() {
    let (_root, store) = rig("federation-accept-media", 234);
    store
        .record_safety_raises(crate::settings::SafetySettings::STRICT)
        .unwrap();
    let mut incoming = new_incoming(HOME, TRANSFER_ID, 7);
    incoming.categories = vec!["media-provider".into(), "ops-secrets".into()];
    store.insert_incoming_transfer(&incoming).unwrap();
    let mut accepted = acceptance(TRANSFER_ID, 7, vec![]);
    accepted.categories = incoming.categories;
    assert_eq!(
        store.accept_incoming_transfer_audited(&accepted).unwrap(),
        crate::federation::TransferAcceptOutcome::Accepted {
            record_version: 1,
            pins: Default::default()
        }
    );
    assert_eq!(
        store.categories("apikey:openai").unwrap(),
        ["media-provider", "ops-secrets"]
    );
}

#[test]
fn incoming_transfer_refuses_agent_ssh_without_writing() {
    let (_root, store) = rig("federation-accept-ssh", 234);
    store
        .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 7))
        .unwrap();
    let mut incoming = acceptance(TRANSFER_ID, 7, vec!["openai".into()]);
    incoming.record.agent_ssh = Some(crate::record::AgentSsh {
        targets: vec![crate::record::AgentSshTarget {
            user: None,
            host: "::1".into(),
            port: None,
        }],
    });
    let before = store.audit_tip().unwrap();
    assert!(matches!(
        store.accept_incoming_transfer_audited(&incoming),
        Err(StoreOpError::InvalidAgentSsh)
    ));
    assert_eq!(local_rows(&store, "apikey:openai"), 0);
    assert!(store.categories("apikey:openai").unwrap().is_empty());
    assert!(store.provider_ids("apikey:openai").unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
    let pending = store.incoming_transfer(HOME, TRANSFER_ID).unwrap().unwrap();
    assert_eq!(
        pending.state,
        crate::federation::IncomingTransferState::Pending
    );
    assert_eq!(pending.sealed, Some(sealed(7)));
}

/// The dedup recheck runs before the queue bounds: with the sender's queue full, the
/// same bytes again answer their stored state and write nothing, while a different
/// transfer is refused as queue-full.
#[test]
fn a_duplicate_is_answered_before_the_queue_full_check() {
    let (_root, store) = rig("federation-dedup-before-queue", 234);
    for index in 0..crate::federation::TRANSFER_PENDING_PER_SENDER_CAP as u8 {
        assert_eq!(
            store
                .insert_incoming_transfer(&new_incoming(HOME, &transfer_id(index), 10 + index))
                .unwrap(),
            crate::federation::IncomingInsert::Inserted
        );
    }
    let counts = store.pending_transfer_counts(HOME).unwrap();
    assert_eq!(counts.from_sender, 8);
    assert!(counts.full());

    let duplicate = store
        .insert_incoming_transfer(&new_incoming(HOME, &transfer_id(0), 10))
        .unwrap();
    assert_eq!(
        duplicate,
        crate::federation::IncomingInsert::Known(crate::federation::IncomingTransferState::Pending)
    );
    let fresh = store
        .insert_incoming_transfer(&new_incoming(HOME, &transfer_id(50), 90))
        .unwrap();
    assert_eq!(fresh, crate::federation::IncomingInsert::QueueFull);
    assert_eq!(store.list_incoming_transfers().unwrap().len(), 8);

    // Another sender has its own queue; an id reused with other bytes is a conflict.
    assert_eq!(
        store
            .insert_incoming_transfer(&new_incoming(OTHER, &transfer_id(0), 10))
            .unwrap(),
        crate::federation::IncomingInsert::Inserted
    );
    assert_eq!(
        store
            .insert_incoming_transfer(&new_incoming(OTHER, &transfer_id(0), 99))
            .unwrap(),
        crate::federation::IncomingInsert::Conflict
    );
}

#[test]
fn the_total_queue_keeps_64_transfers_and_refuses_the_65th_without_eviction() {
    let (_root, store) = rig("federation-total-queue-boundary", 239);
    // One transfer per sender keeps the per-sender cap from masking the total cap.
    for index in 0..64u8 {
        let sender = format!("fed-computer:{index:032x}");
        assert_eq!(
            store
                .insert_incoming_transfer(&new_incoming(&sender, &transfer_id(index), index))
                .unwrap(),
            crate::federation::IncomingInsert::Inserted,
            "transfer {} is admitted",
            index + 1
        );
    }
    let kept = store.list_incoming_transfers().unwrap();
    assert_eq!(kept.len(), 64);
    let counts = store.pending_transfer_counts(HOME).unwrap();
    assert_eq!(counts.total, 64);
    assert_eq!(counts.from_sender, 0);
    assert!(counts.full());
    assert_eq!(
        store
            .insert_incoming_transfer(&new_incoming(HOME, &transfer_id(64), 64))
            .unwrap(),
        crate::federation::IncomingInsert::QueueFull
    );
    assert_eq!(store.list_incoming_transfers().unwrap(), kept);
}

/// Expiry drops the sealed bytes and keeps the id and hash as expired; a decided row
/// is untouched.
#[test]
fn expiry_keeps_the_id_and_hash_but_drops_the_envelope() {
    let (_root, store) = rig("federation-expiry", 235);
    store
        .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 20))
        .unwrap();
    store
        .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID_2, 21))
        .unwrap();
    store
        .reject_incoming_transfer_audited(HOME, TRANSFER_ID_2, "rejected_by_operator")
        .unwrap();
    let later = 1_000 + crate::federation::TRANSFER_RETENTION_MS;
    assert_eq!(store.expire_incoming_transfers(later - 1).unwrap(), 0);
    assert_eq!(store.expire_incoming_transfers(later).unwrap(), 1);
    let row = store
        .incoming_transfer_by_hash(HOME, &sealed(20).body_hash())
        .unwrap()
        .unwrap();
    assert_eq!(row.state, crate::federation::IncomingTransferState::Expired);
    assert!(row.sealed.is_none());
    let rejected = store
        .incoming_transfer(HOME, TRANSFER_ID_2)
        .unwrap()
        .unwrap();
    assert_eq!(
        rejected.state,
        crate::federation::IncomingTransferState::Rejected
    );
    assert_eq!(
        rejected.reject_reason.as_deref(),
        Some("rejected_by_operator")
    );
    assert_eq!(audit_rows(&store, AuditOp::TransferReject).len(), 1);
}

/// Recovery is refused while the transfer key is `Active`; once it is found off
/// `Active`, one transaction replaces it, rejects every pending transfer and abandons
/// every outgoing one, with one `transfer_reject` row each.
#[test]
fn transfer_key_recovery_rejects_pending_and_abandons_outgoing_in_one_transaction() {
    let (_root, store) = rig("federation-key-recovery", 236);
    let old_pem = crate::kem::generate_key().unwrap();
    store
        .create_audited(
            crate::federation::VAULT_TRANSFER_ID,
            &VaultRecord::new_static(
                CredentialKind::KemKey,
                "operator",
                old_pem.into_bytes(),
                None,
            ),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    store
        .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 30))
        .unwrap();
    store
        .insert_incoming_transfer(&new_incoming(OTHER, TRANSFER_ID, 31))
        .unwrap();
    store
        .commit_outgoing_transfer_audited(&new_outgoing(TRANSFER_ID_2, 32))
        .unwrap();
    let new_key = VaultRecord::new_static(
        CredentialKind::KemKey,
        "operator",
        crate::kem::generate_key().unwrap().into_bytes(),
        None,
    );

    let refused =
        store.recover_vault_transfer_key_audited(&new_key, AuditCtx::admin(AuditOp::Overwrite));
    assert!(
        matches!(refused, Err(StoreOpError::TransferKeyProtected)),
        "{refused:?}"
    );
    assert!(audit_rows(&store, AuditOp::TransferReject).is_empty());

    assert!(store
        .force_vault_transfer_key_state_for_test(RecordState::NeedsReauth)
        .unwrap());
    let recovery = store
        .recover_vault_transfer_key_audited(&new_key, AuditCtx::admin(AuditOp::Overwrite))
        .expect("recovery is admitted off Active");
    assert_eq!(recovery.rejected_incoming.len(), 2);
    assert_eq!(
        recovery.abandoned_outgoing,
        vec![crate::federation::RecoveredOutgoing {
            transfer_id: TRANSFER_ID_2.to_string(),
            credential_id: "apikey:openai".to_string(),
            receiver_member: OTHER.to_string(),
        }]
    );
    assert_eq!(
        store.vault_transfer_key_state().unwrap(),
        Some(RecordState::Active)
    );
    let key = store.get(crate::federation::VAULT_TRANSFER_ID).unwrap();
    assert_eq!(key.payload.expose(), new_key.payload.expose());
    let rows = audit_rows(&store, AuditOp::Overwrite);
    let digest = rows.last().unwrap().payload_hash.as_deref().unwrap();
    assert_ne!(digest, hex32(&payload_hash(new_key.payload.expose())));
    assert_eq!(
        digest,
        hex32(&audit::payload_fingerprint(
            &store.audit_key,
            new_key.payload.expose()
        ))
    );
    for sender in [HOME, OTHER] {
        let row = store
            .incoming_transfer(sender, TRANSFER_ID)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.state,
            crate::federation::IncomingTransferState::Rejected
        );
        assert_eq!(row.reject_reason.as_deref(), Some("remote_seal_invalid"));
    }
    let outgoing = store.outgoing_transfer(TRANSFER_ID_2).unwrap().unwrap();
    assert_eq!(
        outgoing.state,
        crate::federation::OutgoingTransferState::Abandoned
    );
    let rejects = audit_rows(&store, AuditOp::TransferReject);
    assert_eq!(rejects.len(), 3);
    let mut actors: Vec<&str> = rejects.iter().map(|row| row.actor.as_str()).collect();
    actors.sort();
    assert_eq!(actors, vec![HOME, OTHER, OTHER]);
    assert!(store.verify_audit_chain().is_ok());
}

#[test]
fn transfer_key_replace_refuses_a_kind_change_without_writing() {
    use crate::federation::VAULT_TRANSFER_ID;

    let (_root, store) = rig("transfer-key-recovery-kind-mismatch", 237);
    let key = VaultRecord::new_static(
        CredentialKind::KemKey,
        "operator",
        crate::kem::generate_key().unwrap().into_bytes(),
        None,
    );
    store.create(VAULT_TRANSFER_ID, &key).unwrap();
    store.replace_envelope_for_test(
        VAULT_TRANSFER_ID,
        VaultRecord::new_static(CredentialKind::Opaque, "test", b"old".to_vec(), None),
    );
    store
        .force_vault_transfer_key_state_for_test(RecordState::NeedsReauth)
        .unwrap();
    let snapshot = || {
        let (version, blob, handles): (i64, Vec<u8>, i64) = store.with_raw_conn(|conn| conn.query_row(
            "SELECT record_version, envelope, (SELECT count(*) FROM handles WHERE credential_id = ?1)
             FROM credentials WHERE credential_id = ?1",
            [VAULT_TRANSFER_ID], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )).unwrap();
        let plain = envelope::open(
            &store.key,
            &blob,
            &RecordBinding {
                credential_id: VAULT_TRANSFER_ID,
                record_version: version as u64,
            },
        )
        .unwrap();
        let record = VaultRecord::decode(&plain).unwrap();
        (
            record.kind,
            version,
            payload_hash(record.payload.expose()),
            handles,
            store.audit_tip().unwrap(),
        )
    };
    let before = snapshot();

    assert!(
        matches!(store.recover_vault_transfer_key_audited(&key, AuditCtx::admin(AuditOp::Overwrite)),
        Err(StoreOpError::KindMismatch { credential_id, stored_kind: CredentialKind::Opaque }) if credential_id == VAULT_TRANSFER_ID)
    );
    assert_eq!(snapshot(), before);
    assert_eq!(
        store.vault_transfer_key_state().unwrap(),
        Some(RecordState::NeedsReauth)
    );
}

#[test]
fn incarnation_transfer_acceptance_creates_then_preserves_row_identity() {
    let (_root, store) = rig("federation-incarnation", 231);
    store
        .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 5))
        .unwrap();
    store
        .accept_incoming_transfer_audited(&acceptance(TRANSFER_ID, 5, vec![]))
        .unwrap();
    let incarnation = store.credential_incarnation("apikey:openai").unwrap();
    assert_eq!(incarnation.len(), 32);
    let mut replacement = acceptance(&transfer_id(2), 6, vec![]);
    replacement.replace = true;
    store
        .insert_incoming_transfer(&new_incoming(HOME, &replacement.transfer_id, 6))
        .unwrap();
    store
        .accept_incoming_transfer_audited(&replacement)
        .unwrap();
    assert_eq!(
        store.credential_incarnation("apikey:openai").unwrap(),
        incarnation
    );
    let empty: i64 = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT count(*) FROM credentials WHERE incarnation IS NULL OR incarnation = ''",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(empty, 0);
}

#[test]
fn flow_entry_incoming_transfer_replacement_carries_the_pin_in_the_same_transaction() {
    let (_root, store) = rig("federation-entry-pin", 231);
    let original = acceptance(TRANSFER_ID, 5, vec![]);
    let id = &original.credential_id;
    store
        .insert_incoming_transfer(&new_incoming(HOME, TRANSFER_ID, 5))
        .unwrap();
    store.accept_incoming_transfer_audited(&original).unwrap();
    store.fenced_write(|tx| {
        let (pin, _) = store.local_flow_entry(tx, id, true)?.unwrap();
        tx.execute("INSERT INTO flow_connect_bindings(provider,connect_ref,credential_id,incarnation,fingerprint) VALUES('openai','card',?1,?2,?3)", rusqlite::params![id, pin.incarnation, pin.fingerprint])?;
        Ok(())
    }).unwrap();
    let binding = || {
        store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT incarnation, fingerprint, replaced FROM flow_connect_bindings",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, bool>(2)?,
                        ))
                    },
                )
            })
            .unwrap()
    };
    let original_pin = binding();
    assert!(!original_pin.2);

    let mut same = acceptance(&transfer_id(2), 6, vec![]);
    same.replace = true;
    store
        .insert_incoming_transfer(&new_incoming(HOME, &same.transfer_id, 6))
        .unwrap();
    store.accept_incoming_transfer_audited(&same).unwrap();
    assert_eq!(binding(), original_pin);

    let mut changed = acceptance(&transfer_id(3), 7, vec!["invalid provider id".into()]);
    changed.replace = true;
    changed.record = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "transfer",
        b"different fixture bytes".to_vec(),
        None,
    );
    store
        .insert_incoming_transfer(&new_incoming(HOME, &changed.transfer_id, 7))
        .unwrap();
    assert!(matches!(
        store.accept_incoming_transfer_audited(&changed),
        Err(StoreOpError::InvalidProviderId { .. })
    ));
    assert_eq!(binding(), original_pin);

    changed.provider_ids.clear();
    store.accept_incoming_transfer_audited(&changed).unwrap();
    let (pin, _) = store
        .store
        .with_conn(|conn| store.local_flow_entry(conn, id, true))
        .unwrap()
        .unwrap();
    assert_ne!(original_pin.1, pin.fingerprint);
    assert_eq!(binding(), (pin.incarnation, pin.fingerprint, false));
    assert_eq!(
        store
            .read_audit(None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "flow_pins_carried")
            .count(),
        1
    );
}

#[test]
fn sharing_source_migration_preserves_operator_rows_and_constrains_sources() {
    use crate::federation::MemberGrantSource;
    let (_root, sqlite) = sqlite("sharing-source-migration", 241);
    migrate_through_for_test(&sqlite, MEMBER_GRANT_SOURCE_SCHEMA_VERSION - 1).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([241; 32])).unwrap();
    store
        .create_member_grant_audited(
            HOME,
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Category("llm-provider".into()),
            "old-pair",
        )
        .unwrap();
    let before = store.list_member_grants().unwrap();
    let audit = store.read_audit(None).unwrap();
    EncryptedStore::migrate(&store.store).unwrap();
    assert_eq!(store.list_member_grants().unwrap(), before);
    assert_eq!(before[0].source, MemberGrantSource::Operator);
    assert_eq!(store.read_audit(None).unwrap(), audit);
    for source in ["operator", "sharing_switch"] {
        store
            .with_raw_conn(|conn| conn.execute("UPDATE member_grants SET source = ?1", [source]))
            .unwrap();
    }
    assert!(store
        .with_raw_conn(|conn| conn.execute("UPDATE member_grants SET source = 'other'", []))
        .is_err());
    assert!(store
        .with_raw_conn(|conn| conn.execute("UPDATE member_grants SET source = NULL", []))
        .is_err());
}

#[test]
fn remote_record_source_readers_default_to_operator_at_schema_38() {
    let (_root, sqlite) = sqlite("remote-source-behind", 242);
    migrate_through_for_test(&sqlite, 38).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([242; 32])).unwrap();
    let second = add_remote(&store, "oauth:anthropic:z");
    let first = add_remote(&store, "oauth:anthropic:a");
    let expected = vec![first, second];
    for record in &expected {
        assert_eq!(record.source, RemoteRecordSource::Operator);
        assert_eq!(record.home_pairing_id, None);
        assert_eq!(
            store.remote_record(&record.credential_id).unwrap().as_ref(),
            Some(record)
        );
    }
    let audit = store.read_audit(None).unwrap();
    assert_eq!(store.list_remote_records().unwrap(), expected);
    let inventory = store.remote_inventory().unwrap();
    assert_eq!(
        inventory
            .iter()
            .map(|row| row.record.clone())
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(store.store.with_conn(read_schema_version).unwrap(), 38);
    assert_eq!(store.read_audit(None).unwrap(), audit);

    EncryptedStore::migrate(&store.store).unwrap();
    assert_eq!(
        store.store.with_conn(read_schema_version).unwrap(),
        newest_migration_version()
    );
    assert_eq!(newest_migration_version(), EXPECTED_LATEST_SCHEMA);
    for record in &expected {
        assert_eq!(
            store.remote_record(&record.credential_id).unwrap().as_ref(),
            Some(record)
        );
    }
    assert_eq!(store.list_remote_records().unwrap(), expected);
    assert_eq!(store.remote_inventory().unwrap(), inventory);
    assert_eq!(store.read_audit(None).unwrap(), audit);
    let stored: Vec<(String, Option<String>)> = store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare("SELECT source, home_pairing_id FROM remote_records")?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(stored, vec![("operator".into(), None); 2]);
}

#[test]
fn remote_record_source_migration_constrains_source_and_pairing_together() {
    let (_root, store) = rig("remote-source-checks", 243);
    let id = "oauth:anthropic:remote";
    let before = add_remote(&store, id);
    assert_eq!(before.source, RemoteRecordSource::Operator);
    assert_eq!(before.home_pairing_id, None);
    let audit = store.read_audit(None).unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE remote_records SET source = 'home_watch', home_pairing_id = 'pair-1'",
                [],
            )
        })
        .unwrap();
    let mut watched = before.clone();
    watched.source = RemoteRecordSource::HomeWatch;
    watched.home_pairing_id = Some("pair-1".into());
    assert_eq!(store.remote_record(id).unwrap(), Some(watched.clone()));
    assert_eq!(store.list_remote_records().unwrap(), vec![watched.clone()]);
    assert_eq!(store.remote_inventory().unwrap()[0].record, watched);
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE remote_records SET source = 'operator', home_pairing_id = NULL",
                [],
            )
        })
        .unwrap();
    for (source, pairing) in [
        (Some("other"), None),
        (None, None),
        (Some("home_watch"), None),
        (Some("operator"), Some("pair-1")),
    ] {
        let result = store.with_raw_conn(|conn| {
            conn.execute(
                "UPDATE remote_records SET source = ?1, home_pairing_id = ?2",
                rusqlite::params![source, pairing],
            )
        });
        assert!(
            result.is_err(),
            "source={source:?}, pairing={pairing:?}: {result:?}"
        );
        assert_eq!(store.remote_record(id).unwrap(), Some(before.clone()));
    }
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

#[test]
fn remote_list_includes_source_and_home_pairing_id_for_each_record() {
    let (_root, store) = rig("remote-list-source", 244);
    let operator = add_remote(&store, "oauth:anthropic:operator");
    let watched = add_remote(&store, "oauth:anthropic:watched");
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE remote_records SET source = 'home_watch', home_pairing_id = 'pair-2' \
                 WHERE credential_id = ?1",
                [&watched.credential_id],
            )
        })
        .unwrap();
    let listed = apply(
        &store,
        AdminOpBody::RemoteList {
            v: ADMIN_OP_SCHEMA_V2,
        },
        ACTOR,
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert_eq!(
        listed,
        serde_json::json!({ "remote_records": [
            {
                "credential_id": operator.credential_id,
                "home": HOME,
                "source": "operator",
                "home_pairing_id": null,
                "incarnation": operator.incarnation,
                "last_home_version": 4,
                "last_home_state": "active",
                "last_home_error": null,
                "last_fetch_outcome": null,
            },
            {
                "credential_id": watched.credential_id,
                "home": HOME,
                "source": "home_watch",
                "home_pairing_id": "pair-2",
                "incarnation": watched.incarnation,
                "last_home_version": 4,
                "last_home_state": "active",
                "last_home_error": null,
                "last_fetch_outcome": null,
            }
        ] })
    );
}

#[test]
fn sharing_reconcile_noop_does_not_signal_or_change_audit_or_generation() {
    use crate::federation::VaultSharingMember;
    let (_root, store) = rig("sharing-noop", 243);
    let members = [VaultSharingMember {
        member_id: HOME.into(),
        pairing_id: "pair-one".into(),
    }];
    for (wanted, expected) in [
        (&[][..], (0, 0)),
        (&members[..], (4, 0)),
        (&members[..], (0, 0)),
        (&[][..], (0, 4)),
        (&[][..], (0, 0)),
    ] {
        let grants = store.list_member_grants().unwrap();
        let audit = store.read_audit(None).unwrap();
        let generation = store.grants_generation().unwrap();
        let writes = store.subscribe_writes();
        let changed = store.reconcile_vault_sharing_audited(wanted).unwrap();
        assert_eq!(changed, expected);
        if changed == (0, 0) {
            assert!(
                !writes.has_changed().unwrap(),
                "a no-op must not send a commit signal"
            );
            assert_eq!(store.list_member_grants().unwrap(), grants);
            assert_eq!(store.read_audit(None).unwrap(), audit);
            assert_eq!(store.grants_generation().unwrap(), generation);
        } else {
            assert!(writes.has_changed().unwrap());
        }
    }
    store
        .create_member_grant_audited(
            HOME,
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Category("llm-provider".into()),
            "operator-pair",
        )
        .unwrap();
    let audit = store.read_audit(None).unwrap();
    let generation = store.grants_generation().unwrap();
    let writes = store.subscribe_writes();
    assert_eq!(store.reconcile_vault_sharing_audited(&[]).unwrap(), (0, 0));
    assert!(!writes.has_changed().unwrap());
    assert_eq!(store.read_audit(None).unwrap(), audit);
    assert_eq!(store.grants_generation().unwrap(), generation);
    assert_eq!(store.list_member_grants().unwrap().len(), 1);
}

#[test]
fn sharing_reconcile_single_grant_changes_still_commit_and_audit() {
    use crate::federation::VaultSharingMember;
    let (_root, store) = rig("sharing-one-change", 244);
    // The operator owns the previous grant set, leaving only connector remote_read to reconcile.
    for (operation, selector) in [
        (
            MemberGrantOperation::RemoteRead,
            MemberGrantSelector::Category("llm-provider".into()),
        ),
        (MemberGrantOperation::SecretUse, MemberGrantSelector::None),
        (
            MemberGrantOperation::TransferDeliver,
            MemberGrantSelector::None,
        ),
    ] {
        store
            .create_member_grant_audited(HOME, operation, &selector, "operator-pair")
            .unwrap();
    }
    let members = [VaultSharingMember {
        member_id: HOME.into(),
        pairing_id: "pair-one".into(),
    }];
    for (wanted, expected, op) in [
        (&members[..], (1, 0), AuditOp::MemberGrantCreate),
        (&[][..], (0, 1), AuditOp::MemberGrantRevoke),
    ] {
        let count = store.read_audit(None).unwrap().len();
        let generation = store.grants_generation().unwrap();
        let writes = store.subscribe_writes();
        assert_eq!(
            store.reconcile_vault_sharing_audited(wanted).unwrap(),
            expected
        );
        assert!(writes.has_changed().unwrap());
        // Federation reads member grants fresh; they do not use the local grants counter.
        assert_eq!(store.grants_generation().unwrap(), generation);
        let audit = store.read_audit(None).unwrap();
        assert_eq!(audit.len(), count + 1);
        assert_eq!(audit.last().unwrap().op, op.as_str());
        assert_eq!(audit.last().unwrap().actor, "vault");
        assert_eq!(store.verify_audit_chain().unwrap(), None);
        let grants = store.list_member_grants().unwrap();
        let connector = grants.iter().find(|grant| {
            grant.operation == MemberGrantOperation::RemoteRead
                && grant.selector == MemberGrantSelector::Category("connector".into())
        });
        if op == AuditOp::MemberGrantCreate {
            let connector = connector.expect("connector grant was not reconciled");
            assert_eq!(connector.member_id, HOME);
            assert_eq!(connector.pairing_id, "pair-one");
            assert_eq!(
                connector.source,
                crate::federation::MemberGrantSource::SharingSwitch
            );
        } else {
            assert!(connector.is_none());
        }
    }
    let remaining = store.list_member_grants().unwrap();
    assert_eq!(remaining.len(), 3);
    assert!(remaining
        .iter()
        .all(|grant| grant.source == crate::federation::MemberGrantSource::Operator));
}

#[test]
fn sharing_reconcile_rolls_back_every_grant_and_audit_on_panic_or_second_audit_failure() {
    use crate::federation::VaultSharingMember;
    for (panic, replacing) in [(true, false), (false, false), (true, true), (false, true)] {
        let (_root, store) = rig(
            if panic {
                "sharing-crash"
            } else {
                "sharing-audit-failure"
            },
            242,
        );
        if replacing {
            store
                .reconcile_vault_sharing_audited(&[VaultSharingMember {
                    member_id: HOME.into(),
                    pairing_id: "old-pair".into(),
                }])
                .unwrap();
        }
        let grants_before = store.list_member_grants().unwrap();
        let members = [VaultSharingMember {
            member_id: HOME.into(),
            pairing_id: "pair-one".into(),
        }];
        let before = store.read_audit(None).unwrap();
        if panic {
            let mut writes = 0;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.reconcile_vault_sharing_inner(&members, || {
                    writes += 1;
                    if writes == 1 {
                        panic!("crash after first audited grant");
                    }
                })
            }));
            assert!(result.is_err());
            assert_eq!(writes, 1);
        } else {
            let trigger = if replacing {
                "CREATE TRIGGER fail_second_sharing_audit BEFORE INSERT ON audit_log WHEN NEW.op = 'member_grant_revoke' AND (SELECT count(*) FROM member_grants) = 1 BEGIN SELECT RAISE(ABORT, 'second revoke audit failed'); END;"
            } else {
                "CREATE TRIGGER fail_second_sharing_audit BEFORE INSERT ON audit_log WHEN NEW.op = 'member_grant_create' AND (SELECT count(*) FROM member_grants) = 2 BEGIN SELECT RAISE(ABORT, 'second grant audit failed'); END;"
            };
            store
                .with_raw_conn(|conn| conn.execute_batch(trigger))
                .unwrap();
            assert!(store.reconcile_vault_sharing_audited(&members).is_err());
        }
        assert_eq!(store.list_member_grants().unwrap(), grants_before);
        assert_eq!(store.read_audit(None).unwrap(), before);
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }
}
