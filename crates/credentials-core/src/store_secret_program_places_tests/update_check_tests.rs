use super::*;
use crate::audit::{AuditCtx, AuditOp};
use crate::program_place_reading::check_program_path;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::sync::Mutex;
use ProgramPlaceOperationError as Error;
use ProgramPlaceUpdatePlan::Change;
use ProgramPlaceUpdateTarget::Add;

// These tests share the process-wide pool of file-reading slots with other tests.
static PROGRAM_READS: Mutex<()> = Mutex::const_new(());

fn set_programs(store: &EncryptedStore, enabled: bool) {
    store
        .set_secret_local_programs_audited(
            enabled,
            AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
        )
        .unwrap();
}

fn write_native(path: &Path, marker: u8) {
    let mut bytes = if cfg!(target_os = "linux") {
        *b"\x7fELF synthetic program "
    } else {
        *b"\xcf\xfa\xed\xfe synthetic program "
    }
    .to_vec();
    bytes.push(marker);
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn program(root: &Path, name: &str) -> PathBuf {
    let path = fs::canonicalize(root).unwrap().join(name);
    write_native(&path, b'a');
    path
}

fn selection(file: &SecretProgramFile) -> ProgramPlaceSelection<'_> {
    ProgramPlaceSelection {
        file: &file.file,
        sha256: &file.sha256,
    }
}

#[tokio::test]
async fn fresh_program_read_ignores_a_reusable_cached_reading() {
    let _reading_slot = PROGRAM_READS.lock().await;
    let (root, store) = rig("program-fresh-read", 52);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let path = program(&root, "entry");
    let path = path.to_str().unwrap();
    let actual = check_program_path(path).await.unwrap();
    assert_eq!(actual.refusal(), None);
    let confirmed = SecretProgramFile {
        file: actual.file().unwrap().into(),
        size: actual.identity().unwrap().size,
        sha256: actual.sha256().unwrap().into(),
    };
    let place = store
        .add_secret_program_place(owner, path, &confirmed, NOW)
        .unwrap()
        .place;
    let ticket = || {
        store
            .begin_secret_program_reading(owner, &place.place_id)
            .unwrap()
    };
    let cached = crate::program_place_reading::ProgramReading {
        sha256: Some("12".repeat(32)),
        ..actual.clone()
    };
    assert_ne!(cached, actual);
    assert!(store
        .complete_secret_program_reading(ticket(), &cached)
        .unwrap());
    let ticket = ticket();
    assert_eq!(ticket.read(true).await.unwrap(), cached);
    assert_eq!(ticket.read(false).await.unwrap(), actual);
}

#[tokio::test]
async fn program_add_rejects_a_malformed_checksum_and_same_path_with_changed_bytes() {
    let _reading_slot = PROGRAM_READS.lock().await;
    let (root, store) = rig("program-selection-checks", 52);
    set_programs(&store, true);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let path = program(&root, "entry");
    let path = path.to_str().unwrap();
    let checked = store.check_secret_program(path).await.unwrap();
    let invalid = ProgramPlaceSelection {
        sha256: &"g".repeat(64),
        ..selection(&checked)
    };
    assert_eq!(
        store
            .prepare_secret_program_update(owner, Add { path }, invalid)
            .await
            .err(),
        Some(Error::Place(Refusal::InvalidParams))
    );

    write_native(Path::new(path), b'b');
    assert_eq!(
        store
            .prepare_secret_program_update(owner, Add { path }, selection(&checked))
            .await
            .err(),
        Some(Error::Place(Refusal::ProgramChanged))
    );
}

#[test]
fn program_add_rechecks_the_enable_switch_inside_the_final_transaction() {
    use std::cell::Cell;
    use std::future::{poll_fn, Future as _};
    use std::pin::pin;
    use std::task::Poll;
    use tokio::{runtime::Builder, sync::oneshot};

    let runtime = Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let _reading_slot = PROGRAM_READS.lock().await;
        let (root, store) = rig("program-switch-at-commit", 52);
        set_programs(&store, true);
        let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
        let owner = owner("sample", &incarnation);
        let path = program(&root, "entry");
        let path = path.to_str().unwrap();
        let checked = store.check_secret_program(path).await.unwrap();
        let Change(plan) = store
            .prepare_secret_program_update(owner, Add { path }, selection(&checked))
            .await
            .unwrap()
        else {
            panic!("a new place needs confirmation");
        };

        // Hold the only blocking worker so the second read cannot finish before
        // the switch flips. Polling first gets past the initial switch check.
        let (started, wait_for_start) = oneshot::channel();
        let (release, stay_held) = oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = stay_held.blocking_recv();
        });
        wait_for_start.await.unwrap();
        let reached_final_transaction = Cell::new(false);
        let mut finish = pin!(store.finish_secret_program_update(
            plan,
            "fixture",
            || NOW,
            || {
                reached_final_transaction.set(true);
                true
            }
        ));
        assert!(poll_fn(|cx| Poll::Ready(finish.as_mut().poll(cx)))
            .await
            .is_pending());
        set_programs(&store, false);
        release.send(()).unwrap();
        worker.await.unwrap();

        assert_eq!(finish.await, Err(Error::Disabled));
        assert!(reached_final_transaction.get());
        assert!(store.list_secret_program_places(owner).unwrap().is_empty());
    });
}

#[tokio::test]
async fn program_add_refuses_an_unusable_value_at_prepare_and_at_commit() {
    let _reading_slot = PROGRAM_READS.lock().await;
    let (root, store) = rig("program-unusable-value", 52);
    set_programs(&store, true);
    let put_key = api_key("sample", "authorization_bearer");
    let incarnation = put(&store, &put_key);
    let owner = owner("sample", &incarnation);
    let path = program(&root, "entry");
    let path = path.to_str().unwrap();
    let checked = store.check_secret_program(path).await.unwrap();
    let prepare = || store.prepare_secret_program_update(owner, Add { path }, selection(&checked));
    let Change(plan) = prepare().await.unwrap() else {
        panic!("a new place needs confirmation");
    };

    // Keep the row and scope unchanged, but install a value that opens to two
    // lines. A program must receive a single line.
    let (scope, _) = put_key.scope_and_material().unwrap();
    let unusable = crate::agent_secret::seal(
        &store.key,
        &incarnation,
        owner.name,
        &scope,
        &SecretMaterial::ApiKey(b"first line\nsecond line".to_vec().into()),
    )
    .unwrap();
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET envelope=?1 WHERE name=?2",
                params![unusable, owner.name],
            )
        })
        .unwrap();
    assert_eq!(prepare().await.err(), Some(Error::ValueUnusable));
    assert_eq!(
        store
            .finish_secret_program_update(plan, "fixture", || NOW, || true)
            .await,
        Err(Error::ValueUnusable)
    );
    assert!(store.list_secret_program_places(owner).unwrap().is_empty());
}

#[tokio::test]
async fn program_add_offers_confirmation_for_the_sixteenth_but_not_the_seventeenth_place() {
    let _reading_slot = PROGRAM_READS.lock().await;
    let (root, store) = rig("program-add-limit", 52);
    set_programs(&store, true);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    for i in 1..16 {
        let path = format!("/synthetic/entry-{i}");
        store
            .add_secret_program_place(owner, &path, &file(&path), NOW)
            .unwrap();
    }

    let path = program(&root, "entry-16");
    let path = path.to_str().unwrap();
    let checked = store.check_secret_program(path).await.unwrap();
    let Change(plan) = store
        .prepare_secret_program_update(owner, Add { path }, selection(&checked))
        .await
        .unwrap()
    else {
        panic!("the sixteenth distinct place needs confirmation");
    };
    store
        .finish_secret_program_update(plan, "fixture", || NOW, || true)
        .await
        .unwrap();
    assert_eq!(store.list_secret_program_places(owner).unwrap().len(), 16);

    let path = program(&root, "entry-17");
    let path = path.to_str().unwrap();
    let checked = store.check_secret_program(path).await.unwrap();
    assert_eq!(
        store
            .prepare_secret_program_update(owner, Add { path }, selection(&checked))
            .await
            .err(),
        Some(Error::Place(Refusal::TooManyPrograms))
    );
}
