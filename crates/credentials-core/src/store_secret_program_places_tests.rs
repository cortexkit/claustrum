use super::*;
use crate::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
use crate::store::taxonomy_tests::{reopen, rig};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::path::Path;

#[path = "store_secret_program_place_list_tests.rs"]
mod list_tests;
#[path = "store_secret_program_places_tests/removal_check_tests.rs"]
mod removal_checks;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "store_secret_program_places_tests/update_check_tests.rs"]
mod update_checks;

const HERE: &str = "11111111111111111111111111111111";
const AWAY: &str = "22222222222222222222222222222222";
const NOW: i64 = 123;

#[test]
fn program_place_reader_refusals_match_the_wire_bodies() {
    use super::{ProgramPlaceOperationError as O, SecretProgramPlaceError as E};
    use crate::program_place_reading::ProgramRefusal;
    use serde_json::Value;

    let samples: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/program-input-v1/refusals.json"
    ))
    .unwrap();
    let reasons = samples["file_refusals"].as_object().unwrap();
    for (reason, reply) in reasons {
        let refusal = ProgramRefusal::from_code(reason).expect("published file refusal reason");
        assert_eq!(&O::Refused(refusal).body(), reply, "{reason}");
    }
    for (case, refusal) in [
        ("invalid_params", E::InvalidParams.into()),
        ("not_found", E::NotFound.into()),
        ("row_changed", E::RowChanged.into()),
        ("too_many_programs", E::TooManyPrograms.into()),
        ("question_too_long", O::QuestionTooLong),
        ("route_closed", O::RouteClosed),
    ] {
        assert_eq!(refusal.body(), samples["place_result"][case], "{case}");
    }
}

fn api_key(name: &str, location: &str) -> SecretPut {
    SecretPut {
        port: None,
        name: name.into(),
        kind: "agent_api_key".into(),
        host: Some("x.test".into()),
        path_prefix: Some("/repo".into()),
        location: Some(location.into()),
        origin: None,
        rules: None,
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: URL_SAFE_NO_PAD.encode(
            deposit_plaintext(&SecretMaterial::ApiKey(
                b"material-canary-9f3a".to_vec().into(),
            ))
            .expose(),
        ),
    }
}

fn put(store: &EncryptedStore, put: &SecretPut) -> String {
    store.secret_put_audited(put, "operator").unwrap();
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT incarnation FROM agent_secrets WHERE name=?1",
                [&put.name],
                |row| row.get(0),
            )
        })
        .unwrap()
}

fn owner<'a>(name: &'a str, incarnation: &'a str) -> SecretProgramPlaceOwner<'a> {
    SecretProgramPlaceOwner {
        machine_id: Some(HERE),
        name,
        incarnation,
    }
}

fn file(path: impl AsRef<Path>) -> SecretProgramFile {
    SecretProgramFile {
        file: path.as_ref().to_str().unwrap().to_owned(),
        size: 37,
        sha256: "1a".repeat(32),
    }
}

fn is_hex_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_place_updates_read_again_and_audit_only_committed_changes() {
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };
    use ProgramPlaceUpdatePlan::{Change, Unchanged};
    use ProgramPlaceUpdateTarget::{Add, Confirm};

    let (root, store) = rig("program-place-operations", 52);
    store
        .set_secret_local_programs_audited(
            true,
            crate::audit::AuditCtx::admin(crate::audit::AuditOp::SecretLocalProgramsSet),
        )
        .unwrap();
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let root = fs::canonicalize(&*root).unwrap();
    let make = |name| {
        let file = root.join(name);
        #[cfg(target_os = "linux")]
        let content = b"\x7fELF synthetic program";
        #[cfg(target_os = "macos")]
        let content = b"\xcf\xfa\xed\xfe synthetic program";
        fs::write(&file, content).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        file
    };
    let a = make("backup-a");
    let b = make("backup-b");
    let chosen = root.join("backup-tool");
    let point_to = |file: &Path| {
        if chosen.is_symlink() {
            fs::remove_file(&chosen).unwrap();
        }
        symlink(file, &chosen).unwrap();
    };
    let path = chosen.to_str().unwrap();
    point_to(&a);
    let audit = || {
        store
            .with_raw_conn(|conn| {
                conn.prepare(
                    "SELECT op, credential_id, actor, payload_hash FROM audit_log
                      WHERE op LIKE 'secret_program_%' ORDER BY seq",
                )?
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    };
    let selected = store.check_secret_program(path).await.unwrap();
    assert_eq!(selected.file, a.to_str().unwrap());
    assert!(audit().is_empty());
    let first = ProgramPlaceSelection {
        file: &selected.file,
        sha256: &selected.sha256,
    };
    let second = ProgramPlaceSelection {
        file: b.to_str().unwrap(),
        ..first
    };
    let add = Add { path };

    // The target changed to the same bytes at a different resolved path before the first read.
    point_to(&b);
    assert!(matches!(
        store.prepare_secret_program_update(owner, add, first).await,
        Err(ProgramPlaceOperationError::Place(
            SecretProgramPlaceError::ProgramChanged
        ))
    ));
    point_to(&a);
    let Change(plan) = store
        .prepare_secret_program_update(owner, add, first)
        .await
        .unwrap()
    else {
        panic!("a new place needs confirmation");
    };
    point_to(&b);
    assert!(matches!(
        store
            .finish_secret_program_update(plan, "fixture", || NOW, || true)
            .await,
        Err(ProgramPlaceOperationError::Place(
            SecretProgramPlaceError::ProgramChanged
        ))
    ));
    assert!(store.list_secret_program_places(owner).unwrap().is_empty());
    assert!(audit().is_empty());

    point_to(&a);
    let Change(plan) = store
        .prepare_secret_program_update(owner, add, first)
        .await
        .unwrap()
    else {
        panic!("a refused add must not leave a place");
    };
    assert!(matches!(
        store
            .finish_secret_program_update(plan, "fixture", || NOW, || false)
            .await,
        Err(ProgramPlaceOperationError::RouteClosed)
    ));
    assert!(store.list_secret_program_places(owner).unwrap().is_empty());
    let Change(plan) = store
        .prepare_secret_program_update(owner, add, first)
        .await
        .unwrap()
    else {
        panic!("a closed route must not leave a place");
    };
    let place = store
        .finish_secret_program_update(plan, "fixture", || NOW, || true)
        .await
        .unwrap();
    assert_eq!(
        place.body(),
        serde_json::json!({"path":path,"place_id":place.place_id,
        "file":selected.file,"size":selected.size,"sha256":selected.sha256,"state":"ok"})
    );
    let confirm = Confirm {
        place_id: &place.place_id,
    };
    let listed_place = || {
        use crate::store::FleetPageInputs;
        store
            .secret_desktop_list_with(
                FleetPageInputs {
                    machine: Some(HERE),
                    ..Default::default()
                },
                || NOW,
            )
            .unwrap()["secrets"][0]["programs"][0]
            .clone()
    };

    point_to(&b);
    assert_eq!(
        store.check_secret_program(path).await.unwrap().file,
        second.file
    );
    assert_eq!(
        listed_place()["state"],
        "ok",
        "check must not update a place"
    );
    let Unchanged(retry) = store
        .prepare_secret_program_update(owner, add, first)
        .await
        .unwrap()
    else {
        panic!("a lost add reply must not ask again");
    };
    assert_eq!(retry.confirmation_id, place.confirmation_id);
    assert_eq!(retry.body()["state"], "changed");
    assert_eq!(retry.body()["found"]["file"], second.file);
    assert!(matches!(
        store
            .prepare_secret_program_update(owner, add, second)
            .await,
        Err(ProgramPlaceOperationError::Place(
            SecretProgramPlaceError::ProgramChanged
        ))
    ));
    assert_eq!(listed_place(), retry.body());
    let Change(plan) = store
        .prepare_secret_program_update(owner, confirm, second)
        .await
        .unwrap()
    else {
        panic!("a new file needs confirmation");
    };
    point_to(&a);
    assert!(matches!(
        store
            .finish_secret_program_update(plan, "fixture", || NOW, || true)
            .await,
        Err(ProgramPlaceOperationError::Place(
            SecretProgramPlaceError::ProgramChanged
        ))
    ));
    assert_eq!(listed_place(), place.body());

    // A replacement value over the program-input limit does not invalidate its place.
    use crate::store::{SecretEdit, SecretEditOutcome};
    let material = URL_SAFE_NO_PAD
        .encode(deposit_plaintext(&SecretMaterial::ApiKey(vec![b'q'; 1_025].into())).expose());
    let edit = SecretEdit {
        edit_id: "01HF7YB0000000000000000001",
        name: owner.name,
        incarnation: owner.incarnation,
        revision: 1,
        scope: None,
        material_b64url: Some(&material),
        items: None,
    };
    let admit = |_: &Connection| Ok(());
    let SecretEditOutcome::Confirm(review) =
        store.review_secret_edit(&edit, "fixture", &admit).unwrap()
    else {
        panic!("a new value needs confirmation");
    };
    store
        .commit_secret_edit(&edit, "fixture", &review, &admit)
        .unwrap();
    assert_eq!(listed_place(), place.body());

    point_to(&b);
    let Change(plan) = store
        .prepare_secret_program_update(owner, confirm, second)
        .await
        .unwrap()
    else {
        panic!("a refused confirmation must not change the pinned file");
    };
    let changed = store
        .finish_secret_program_update(plan, "fixture", || NOW, || true)
        .await
        .unwrap();
    assert_eq!(changed.place_id, place.place_id);
    assert_ne!(changed.confirmation_id, place.confirmation_id);
    assert_eq!(changed.confirmed.file, second.file);
    let Unchanged(retry) = store
        .prepare_secret_program_update(owner, confirm, second)
        .await
        .unwrap()
    else {
        panic!("a lost confirm reply must not ask again");
    };
    assert_eq!(retry.confirmation_id, changed.confirmation_id);
    for expected in [true, false] {
        assert_eq!(
            store.remove_secret_program_audited(owner, &place.place_id, "fixture", true, || true),
            Ok(expected)
        );
    }
    let mut fields = Vec::new();
    for field in [incarnation.as_bytes(), place.place_id.as_bytes()] {
        fields.extend_from_slice(&32u64.to_le_bytes());
        fields.extend_from_slice(field);
    }
    let hash = crate::store::sha256_hex_of_bytes(&fields);
    assert_eq!(
        audit(),
        [
            "secret_program_add",
            "secret_program_confirm",
            "secret_program_remove"
        ]
        .map(|op| (
            op.into(),
            "secret|sample".into(),
            "fixture".into(),
            hash.clone()
        ))
    );
}

#[test]
fn program_reading_completion_keeps_the_later_read_and_the_current_confirmation() {
    use crate::program_place_reading::{ProgramReading, ProgramRefusal};

    let (root, store) = rig("program-place-reading-order", 51);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let path = root.join("chosen");
    let a = file(root.join("file-a"));
    let b = file(root.join("file-b"));
    let place = store
        .add_secret_program_place(owner, path.to_str().unwrap(), &a, NOW)
        .unwrap()
        .place;
    let begin = || {
        store
            .begin_secret_program_reading(owner, &place.place_id)
            .unwrap()
    };
    let list = || store.list_secret_program_places(owner).unwrap().remove(0);

    let missing = ProgramReading::refused(ProgramRefusal::Missing);
    let refused = ProgramReading::refused(ProgramRefusal::TooLarge);
    let writes = store.subscribe_writes();
    assert!(store
        .complete_secret_program_reading(begin(), &missing)
        .unwrap());
    let older = begin();
    let newer = begin();
    assert_eq!(
        list().last_reading.unwrap().state,
        SecretProgramPlaceState::Missing
    );
    assert!(store
        .complete_secret_program_reading(newer, &refused)
        .unwrap());
    assert!(!store
        .complete_secret_program_reading(older, &missing)
        .unwrap());
    let current = list();
    assert_eq!(current.confirmed, a);
    assert_eq!(current.confirmation_id, place.confirmation_id);
    assert!(
        !writes.has_changed().unwrap(),
        "cache writes are not events"
    );
    assert_eq!(
        current.last_reading.unwrap(),
        SecretProgramLastReading {
            state: SecretProgramPlaceState::Refused,
            reading: refused.clone(),
        }
    );

    let held = begin();
    let second = store
        .confirm_secret_program_place(owner, &place.place_id, &place.confirmation_id, &b, NOW)
        .unwrap()
        .place;
    let third = store
        .confirm_secret_program_place(owner, &place.place_id, &second.confirmation_id, &a, NOW)
        .unwrap()
        .place;
    // The bytes and time are the same as when the held reading began, but the
    // confirmation is different. No completed reading for it has been stored yet.
    assert!(!store
        .complete_secret_program_reading(held, &missing)
        .unwrap());
    assert_eq!(list(), third);
    assert!(list().last_reading.is_none());
    assert!(store
        .complete_secret_program_reading(begin(), &refused)
        .unwrap());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_place_state_uses_the_chosen_path_but_never_changes_the_confirmation() {
    use crate::program_place_reading::check_program_path;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    let (root, store) = rig("program-place-reading-state", 51);
    let root = fs::canonicalize(&*root).unwrap();
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let a = root.join("first-target");
    let b = root.join("other-target");
    let chosen = root.join("chosen");
    let bytes = if cfg!(target_os = "linux") {
        b"\x7fELF synthetic"
    } else {
        b"\xcf\xfa\xed\xfe synthetic"
    };
    let make = |path: &Path| {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    make(&a);
    make(&b);
    symlink(&a, &chosen).unwrap();
    let path = chosen.to_str().unwrap();
    let first = check_program_path(path).await.unwrap();
    assert_eq!(first.refusal(), None);
    let confirmed = SecretProgramFile {
        file: first.file().unwrap().to_owned(),
        size: first.identity().unwrap().size,
        sha256: first.sha256().unwrap().to_owned(),
    };
    let place = store
        .add_secret_program_place(owner, path, &confirmed, NOW)
        .unwrap()
        .place;
    let refresh = || async {
        let ticket = store
            .begin_secret_program_reading(owner, &place.place_id)
            .unwrap();
        let observed = ticket.read(true).await.unwrap();
        assert!(store
            .complete_secret_program_reading(ticket, &observed)
            .unwrap());
        let mut current = store.list_secret_program_places(owner).unwrap().remove(0);
        let cached = current.last_reading.take().unwrap();
        assert_eq!(current, place);
        cached
    };

    let initial = refresh().await;
    assert_eq!(initial.state, SecretProgramPlaceState::Ok);
    assert!(initial.found().is_none());

    fs::remove_file(&chosen).unwrap();
    symlink(&b, &chosen).unwrap();
    let changed = refresh().await;
    assert_eq!(changed.state, SecretProgramPlaceState::Changed);
    assert_eq!(
        changed.found().unwrap(),
        SecretProgramFile {
            file: b.to_str().unwrap().into(),
            ..confirmed.clone()
        }
    );

    fs::remove_file(&chosen).unwrap();
    symlink(&a, &chosen).unwrap();
    let replacement = root.join("replacement");
    make(&replacement);
    fs::rename(&replacement, &a).unwrap();
    let unchanged = refresh().await;
    assert_ne!(unchanged.reading.identity(), initial.reading.identity());
    assert_eq!(unchanged.state, SecretProgramPlaceState::Ok);
    assert!(unchanged.found().is_none());

    fs::remove_file(&a).unwrap();
    assert_eq!(refresh().await.state, SecretProgramPlaceState::Missing);
}

#[test]
fn places_keep_the_chosen_path_and_distinguish_each_confirmation_even_at_one_time() {
    let (root, store) = rig("program-place-confirm", 51);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let path = root.join("chosen");
    let path = path.to_str().unwrap();
    let a = file(root.join("resolved-a"));
    let b = file(root.join("resolved-b"));
    let add = |file| store.add_secret_program_place(owner, path, file, NOW);
    let first = add(&a).unwrap();
    assert!(first.changed);
    assert_eq!(
        (first.place.path.as_str(), &first.place.confirmed),
        (path, &a)
    );
    assert_eq!(first.place.confirmed_at_ms, NOW);
    assert!(is_hex_id(&first.place.place_id));
    assert!(is_hex_id(&first.place.confirmation_id));
    assert_eq!(
        add(&a).unwrap(),
        SecretProgramPlaceWrite {
            changed: false,
            ..first.clone()
        }
    );
    assert_eq!(add(&b), Err(Refusal::ProgramChanged));

    let confirm = |old: &SecretProgramPlace, file: &SecretProgramFile| {
        store.confirm_secret_program_place(owner, &old.place_id, &old.confirmation_id, file, NOW)
    };
    let second = confirm(&first.place, &b).unwrap();
    assert!(
        second.changed,
        "a different resolved path counts even with the same bytes"
    );
    assert_eq!(second.place.place_id, first.place.place_id);
    assert_eq!(second.place.path, path);
    assert_eq!(second.place.confirmed, b);
    assert_ne!(second.place.confirmation_id, first.place.confirmation_id);
    assert_eq!(
        confirm(&first.place, &b).unwrap(),
        SecretProgramPlaceWrite {
            changed: false,
            ..second.clone()
        }
    );
    assert_eq!(confirm(&first.place, &a), Err(Refusal::ProgramChanged));

    let third = confirm(&second.place, &a).unwrap();
    assert!(third.changed);
    assert!(is_hex_id(&third.place.confirmation_id));
    assert_eq!(third.place.confirmed_at_ms, NOW);
    assert_eq!(third.place.confirmed, a);
    assert_ne!(third.place.confirmation_id, first.place.confirmation_id);
    assert_ne!(third.place.confirmation_id, second.place.confirmation_id);
    let other_size = SecretProgramFile {
        size: a.size + 1,
        ..a.clone()
    };
    let fourth = confirm(&third.place, &other_size).unwrap();
    assert!(
        fourth.changed,
        "size is compared even if the other fields agree"
    );
    let other_sha256 = SecretProgramFile {
        sha256: "2b".repeat(32),
        ..other_size
    };
    let fifth = confirm(&fourth.place, &other_sha256).unwrap();
    assert!(
        fifth.changed,
        "SHA-256 is compared even if the other fields agree"
    );
    assert_eq!(
        store.list_secret_program_places(owner).unwrap(),
        [fifth.place]
    );
}

#[test]
fn places_accept_16_and_refuse_17_per_key_on_each_computer() {
    let (root, store) = rig("program-place-limit", 51);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let first_key = owner("sample", &incarnation);
    let away = SecretProgramPlaceOwner {
        machine_id: Some(AWAY),
        ..first_key
    };
    let file = file(root.join("resolved"));
    let add = |owner, i: u8| {
        store.add_secret_program_place(
            owner,
            root.join(i.to_string()).to_str().unwrap(),
            &file,
            NOW,
        )
    };
    let foreign = add(away, 1).unwrap().place;
    assert!(store
        .list_secret_program_places(first_key)
        .unwrap()
        .is_empty());
    assert!(!store
        .remove_secret_program_place(first_key, &foreign.place_id)
        .unwrap());
    assert_eq!(
        store.confirm_secret_program_place(
            first_key,
            &foreign.place_id,
            &foreign.confirmation_id,
            &file,
            NOW
        ),
        Err(Refusal::NotFound)
    );
    for i in 1..=16 {
        assert!(add(first_key, i).unwrap().changed);
    }
    let local = store.list_secret_program_places(first_key).unwrap();
    assert_eq!(local.len(), 16);
    assert!(!local.contains(&foreign));
    assert_eq!(add(first_key, 17), Err(Refusal::TooManyPrograms));
    assert!(
        !add(first_key, 16).unwrap().changed,
        "an exact repeat isn't an addition"
    );
    assert_eq!(store.list_secret_program_places(away).unwrap(), [foreign]);

    let other = put(&store, &api_key("other", "authorization_bearer"));
    assert!(add(owner("other", &other), 1).unwrap().changed);
    assert!(store
        .remove_secret_program_place(first_key, &local[0].place_id)
        .unwrap());
    assert!(!store
        .remove_secret_program_place(first_key, &local[0].place_id)
        .unwrap());
    assert!(add(first_key, 17).unwrap().changed);
}

#[test]
fn places_require_a_machine_and_an_active_api_key_including_basic() {
    let (root, store) = rig("program-place-kind", 51);
    store.fenced_write(|tx| tx.execute_batch(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES ('secret.basic_auth', 'true', 1);
         INSERT INTO agent_secrets
            (name, incarnation, kind, state, origin, scope_json, record_version, key_id, envelope, created_at_ms)
         VALUES ('login', '00000000000000000000000000000001', 'site_login', 'active', 'https://x.test', NULL, 1, 'fixture', x'00', 0),
                ('sudo', '00000000000000000000000000000002', 'local_program', 'active', NULL, '{}', 1, 'fixture', x'00', 0);"
    )).unwrap();
    let basic = put(&store, &api_key("sample", "authorization_basic:git"));
    let basic = owner("sample", &basic);
    let file = file(root.join("resolved"));
    let path = root.join("chosen");
    let path = path.to_str().unwrap();
    let place = store
        .add_secret_program_place(basic, path, &file, NOW)
        .unwrap()
        .place;

    for machine_id in [None, Some("")] {
        let missing = SecretProgramPlaceOwner {
            machine_id,
            ..basic
        };
        assert_eq!(
            store.list_secret_program_places(missing),
            Err(Refusal::SetupIncomplete)
        );
        assert_eq!(
            store.add_secret_program_place(missing, path, &file, NOW),
            Err(Refusal::SetupIncomplete)
        );
        assert_eq!(
            store.confirm_secret_program_place(
                missing,
                &place.place_id,
                &place.confirmation_id,
                &file,
                NOW
            ),
            Err(Refusal::SetupIncomplete)
        );
        assert_eq!(
            store.remove_secret_program_place(missing, &place.place_id),
            Err(Refusal::SetupIncomplete)
        );
    }
    for (name, incarnation) in [
        ("login", "00000000000000000000000000000001"),
        ("sudo", "00000000000000000000000000000002"),
    ] {
        assert_eq!(
            store.add_secret_program_place(owner(name, incarnation), path, &file, NOW),
            Err(Refusal::WrongKind)
        );
    }
    assert_eq!(
        store.add_secret_program_place(basic, "relative", &file, NOW),
        Err(Refusal::InvalidParams)
    );
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET state='corrupt' WHERE name='sample'",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        store.list_secret_program_places(basic),
        Err(Refusal::NotFound)
    );
    assert_eq!(
        store.add_secret_program_place(basic, path, &file, NOW),
        Err(Refusal::NotFound)
    );
}

#[test]
fn place_writes_leave_website_grants_destination_and_sync_intact() {
    let (root, store) = rig("program-place-isolation", 51);
    let put_key = api_key("sample", "authorization_bearer");
    let incarnation = put(&store, &put_key);
    let owner = owner("sample", &incarnation);
    store.fenced_write(|tx| tx.execute(
        "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
             scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256)
         VALUES ('grant', 'sample', ?1, 'owner', 'head', 'ref', 'scope', 'permanent', ?2, 1, 'fixture')",
        params![incarnation, i64::MAX],
    )).unwrap();
    let unchanged = || {
        store.with_raw_conn(|conn| {
        conn.query_row(
            "SELECT host, path_prefix, location, scope_json, envelope,
                    (SELECT count(*) FROM secret_grants),
                    (SELECT group_concat(grant_id || ':' || scope_ref || ':' || duration) FROM secret_grants),
                    (SELECT group_concat(item_id || ':' || version) FROM sync_owned_items)
             FROM agent_secrets WHERE name='sample'",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?, r.get::<_, Vec<u8>>(4)?, r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?, r.get::<_, Option<String>>(7)?)),
        )
    }).unwrap()
    };
    let before = unchanged();
    let path = root.join("chosen");
    let a = file(root.join("resolved-a"));
    let b = file(root.join("resolved-b"));
    let place = store
        .add_secret_program_place(owner, path.to_str().unwrap(), &a, NOW)
        .unwrap()
        .place;
    assert!(unchanged() == before);
    let confirmed = store
        .confirm_secret_program_place(owner, &place.place_id, &place.confirmation_id, &b, NOW)
        .unwrap()
        .place;
    assert!(unchanged() == before);

    let (scope, _) = put_key.scope_and_material().unwrap();
    let edited = crate::agent_secret::seal(
        &store.key,
        &incarnation,
        "sample",
        &scope,
        &SecretMaterial::ApiKey(b"a new\nvalue".to_vec().into()),
    )
    .unwrap();
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET envelope=?1 WHERE name='sample'",
                [edited],
            )
        })
        .unwrap();
    assert_eq!(
        store.list_secret_program_places(owner).unwrap(),
        [confirmed]
    );
    let before_remove = unchanged();
    assert!(store
        .remove_secret_program_place(owner, &place.place_id)
        .unwrap());
    assert!(unchanged() == before_remove);
}

fn place_count(store: &EncryptedStore, incarnation: &str) -> i64 {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT count(*) FROM secret_program_places WHERE incarnation=?1",
                [incarnation],
                |r| r.get(0),
            )
        })
        .unwrap()
}

#[test]
fn operator_delete_removes_an_incarnations_places_on_every_computer() {
    let (root, store) = rig("program-place-delete", 51);
    let key = api_key("sample", "authorization_bearer");
    let original = put(&store, &key);
    let old = owner("sample", &original);
    let away = SecretProgramPlaceOwner {
        machine_id: Some(AWAY),
        ..old
    };
    let path = root.join("chosen");
    let path = path.to_str().unwrap();
    let file = file(root.join("resolved"));
    for owner in [old, away] {
        store
            .add_secret_program_place(owner, path, &file, NOW)
            .unwrap();
    }
    let other = put(&store, &api_key("other", "authorization_bearer"));
    store
        .add_secret_program_place(owner("other", &other), path, &file, NOW)
        .unwrap();
    assert_eq!(place_count(&store, &original), 2);

    store
        .secret_operator_delete_audited("sample", "operator")
        .unwrap();
    assert_eq!(place_count(&store, &original), 0);
    assert_eq!(place_count(&store, &other), 1);
    assert_eq!(
        store.list_secret_program_places(old),
        Err(Refusal::NotFound)
    );
    let replacement = put(&store, &key);
    assert_ne!(replacement, original);
    assert_eq!(
        store.list_secret_program_places(old),
        Err(Refusal::RowChanged)
    );
    assert!(store
        .list_secret_program_places(owner("sample", &replacement))
        .unwrap()
        .is_empty());
}

#[test]
fn orphaned_place_never_lists_or_matches_a_replacement_with_the_same_name() {
    let (root, store) = rig("program-place-orphan", 51);
    let key = api_key("sample", "authorization_bearer");
    let original = put(&store, &key);
    let old = owner("sample", &original);
    let path = root.join("chosen");
    let file = file(root.join("resolved"));
    let orphan = store
        .add_secret_program_place(old, path.to_str().unwrap(), &file, NOW)
        .unwrap()
        .place;
    store
        .fenced_write(|tx| tx.execute("DELETE FROM agent_secrets WHERE name='sample'", []))
        .unwrap();
    assert_eq!(
        place_count(&store, &original),
        1,
        "simulate a store with a stray row"
    );
    assert_eq!(
        store.list_secret_program_places(old),
        Err(Refusal::NotFound)
    );

    let replacement = put(&store, &key);
    let current = owner("sample", &replacement);
    assert!(store
        .list_secret_program_places(current)
        .unwrap()
        .is_empty());
    assert_eq!(
        store.confirm_secret_program_place(
            current,
            &orphan.place_id,
            &orphan.confirmation_id,
            &file,
            NOW
        ),
        Err(Refusal::NotFound)
    );
    assert!(!store
        .remove_secret_program_place(current, &orphan.place_id)
        .unwrap());
}

#[test]
fn restoring_a_snapshot_brings_back_its_places_only_on_the_same_computer() {
    const SEED: u8 = 51;
    let (root, store) = rig("program-place-restore", SEED);
    let key = api_key("sample", "authorization_bearer");
    let original = put(&store, &key);
    let old = owner("sample", &original);
    let path = root.join("chosen");
    let path = path.to_str().unwrap();
    let file = file(root.join("resolved"));
    let original_place = store
        .add_secret_program_place(old, path, &file, NOW)
        .unwrap()
        .place;
    let snapshot = root.join("snapshot.db");
    store
        .with_raw_conn(|conn| conn.execute("VACUUM INTO ?1", [snapshot.to_str().unwrap()]))
        .unwrap();

    store
        .secret_operator_delete_audited("sample", "operator")
        .unwrap();
    let replacement = put(&store, &key);
    let current = owner("sample", &replacement);
    let latest = store
        .add_secret_program_place(current, path, &file, NOW)
        .unwrap()
        .place;
    assert_ne!(latest.place_id, original_place.place_id);
    drop(store);
    std::fs::copy(snapshot, root.join("store.db")).unwrap();

    let store = reopen(&root, SEED);
    assert_eq!(place_count(&store, &replacement), 0);
    assert_eq!(
        store.list_secret_program_places(current),
        Err(Refusal::RowChanged)
    );
    assert_eq!(
        store.list_secret_program_places(old).unwrap(),
        [original_place]
    );
    let copied = SecretProgramPlaceOwner {
        machine_id: Some(AWAY),
        ..old
    };
    assert!(store.list_secret_program_places(copied).unwrap().is_empty());
}
