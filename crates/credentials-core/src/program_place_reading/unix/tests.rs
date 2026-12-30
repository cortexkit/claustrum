use super::*;
use crate::test_support::TestTempDir;
use secret_rules::program_place::Refused;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::sync::oneshot;

#[path = "tests/file_check_tests.rs"]
mod file_checks;

fn native_bytes() -> &'static [u8] {
    #[cfg(target_os = "linux")]
    {
        b"\x7fELF synthetic program"
    }
    #[cfg(target_os = "macos")]
    {
        b"\xcf\xfa\xed\xfe synthetic program"
    }
}

fn fixture(root: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn reads_full_file_and_refuses_shell_script_missing_pipe_and_unsafe_resolved_path() {
    let root = TestTempDir::new("program-reading-facts");
    let dir = fs::canonicalize(&*root).unwrap();
    let mut bytes = native_bytes().to_vec();
    bytes.resize(HEAD_BYTES + 10, b'x');
    let native = fixture(&dir, "backup-tool", &bytes);
    let chosen = dir.join("my backup");
    symlink(&native, &chosen).unwrap();
    let read = |path: &Path| observe(path.to_str().unwrap(), None, || false).unwrap();
    let observed = read(&chosen);
    assert_eq!(observed.file(), native.to_str());
    assert_eq!(observed.refusal(), None);
    assert_eq!(
        observed.identity().unwrap(),
        identity(&fs::metadata(&native).unwrap())
    );
    assert_eq!(
        observed.sha256().unwrap(),
        format!("{:x}", Sha256::digest(&bytes))
    );

    let shell = dir.join("bash");
    symlink(&native, &shell).unwrap();
    let mut unsafe_leaf = native.file_name().unwrap().to_os_string();
    unsafe_leaf.push("\u{202e}");
    let unsafe_target = fixture(&dir, unsafe_leaf.to_str().unwrap(), native_bytes());
    let unsafe_link = dir.join("unsafe-link");
    symlink(unsafe_target, &unsafe_link).unwrap();
    let script = fixture(&dir, "script-tool", b"#!/usr/bin/example\n");
    let fifo = dir.join("pipe");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    for (path, reason) in [
        (shell, ProgramRefusal::Rule(Refused::Shell)),
        (script, ProgramRefusal::Rule(Refused::Script)),
        (dir.join("does-not-exist"), ProgramRefusal::Missing),
        (fifo, ProgramRefusal::Rule(Refused::NotAFile)),
        (unsafe_link, ProgramRefusal::PathUnsafe),
    ] {
        assert_eq!(read(&path).refusal(), Some(reason), "{}", path.display());
    }
}

#[test]
fn program_size_accepts_one_gib_and_refuses_one_byte_more() {
    assert_eq!(check_size(1_073_741_824), Ok(()));
    assert_eq!(check_size(1_073_741_825), Err(ProgramRefusal::TooLarge));

    let root = TestTempDir::new("program-reading-size");
    let path = fixture(&root, "big-file", native_bytes());
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(1_073_741_825)
        .unwrap();
    let reading = observe(path.to_str().unwrap(), None, || false).unwrap();
    assert_eq!(reading.refusal(), Some(ProgramRefusal::TooLarge));
    assert_eq!(reading.sha256(), None);
}

#[test]
fn only_the_same_resolved_path_identity_and_rule_version_reuse_the_content() {
    let root = TestTempDir::new("program-reading-cache");
    let path = fixture(&root, "entry", b"#!/usr/bin/example\n");
    let read = |cached: Option<&ProgramReading>| {
        observe(path.to_str().unwrap(), cached, || false).unwrap()
    };
    let real = read(None);
    let mut sentinel = ProgramReading {
        sha256: Some("12".repeat(32)),
        refusal: None,
        ..real.clone()
    };
    assert_eq!(read(Some(&sentinel)), sentinel);

    sentinel.rule_version = 0;
    let new_rule = read(Some(&sentinel));
    assert_eq!(
        new_rule.refusal(),
        Some(ProgramRefusal::Rule(Refused::Script))
    );
    assert_eq!(new_rule, real);
    sentinel.rule_version = RULE_VERSION;

    let other_path = fixture(&root, "other", native_bytes());
    let file = sentinel
        .file
        .replace(other_path.to_str().unwrap().to_owned());
    assert_eq!(read(Some(&sentinel)), real);
    sentinel.file = file;

    // Each component is necessary, even if a restored cache has the right digest.
    let actual = sentinel.identity.unwrap();
    for identity in [
        ProgramFileIdentity {
            device: actual.device + 1,
            ..actual
        },
        ProgramFileIdentity {
            inode: actual.inode + 1,
            ..actual
        },
        ProgramFileIdentity {
            size: actual.size + 1,
            ..actual
        },
        ProgramFileIdentity {
            ctime: actual.ctime + 1,
            ..actual
        },
        ProgramFileIdentity {
            ctime_nsec: actual.ctime_nsec + 1,
            ..actual
        },
    ] {
        sentinel.identity = Some(identity);
        assert_eq!(read(Some(&sentinel)), real);
    }
}

type HeldWorker = (
    oneshot::Receiver<()>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<ProgramReading, ProgramReadError>>,
);

#[test]
fn program_place_list_has_one_lane_that_does_not_take_a_foreground_slot() {
    let (list, first) = read_lane("/sample/one", ProgramReadSource::List);
    let (other_list, second) = read_lane("/sample/two", ProgramReadSource::List);
    assert!(Arc::ptr_eq(list, other_list));
    assert_eq!(first, second);
    let (foreground, _) = read_lane("/sample/one", ProgramReadSource::Place("one"));
    let (check, _) = read_lane("/sample/one", ProgramReadSource::Check);
    assert!(!Arc::ptr_eq(list, foreground));
    assert!(Arc::ptr_eq(foreground, check));
}

fn hold_worker(slots: &Arc<ReadSlots>, id: &str) -> HeldWorker {
    let slots = Arc::clone(slots);
    let key = ReadKey::Place(id.to_owned());
    let (started, wait_for_start) = oneshot::channel();
    let (release, stay_held) = oneshot::channel();
    let handle = tokio::spawn(async move {
        run_worker(&slots, key, |_| {
            started.send(()).unwrap();
            let _ = stay_held.blocking_recv();
            Ok(ProgramReading::refused(ProgramRefusal::Missing))
        })
        .await
    });
    (wait_for_start, release, handle)
}

#[tokio::test(start_paused = true)]
async fn program_read_workers_hold_four_slots_and_timeout_at_ten_seconds() {
    let slots = Arc::new(ReadSlots::default());
    let mut held = Vec::new();
    for id in ["one", "two", "three", "four"] {
        let (started, release, answer) = hold_worker(&slots, id);
        started.await.unwrap();
        held.push((release, answer));
        if id == "one" {
            assert_eq!(
                run_worker(&slots, ReadKey::Place(id.into()), |_| unreachable!()).await,
                Err(ProgramReadError::Busy),
            );
        }
    }
    let fifth = || ReadKey::Place("five".into());
    assert_eq!(
        run_worker(&slots, fifth(), |_| unreachable!()).await,
        Err(ProgramReadError::Busy)
    );

    tokio::time::advance(Duration::from_millis(9_999)).await;
    let (release, answer) = held.remove(0);
    release.send(()).unwrap();
    assert_eq!(
        answer.await.unwrap().unwrap().refusal(),
        Some(ProgramRefusal::Missing)
    );
    let (started, release_fifth, answer_fifth) = hold_worker(&slots, "five");
    started.await.unwrap();

    tokio::time::advance(Duration::from_millis(1)).await;
    let mut still_blocked = Vec::new();
    for (release, answer) in held {
        assert_eq!(
            answer.await.unwrap().unwrap().refusal(),
            Some(ProgramRefusal::Unreadable)
        );
        still_blocked.push(release);
    }
    // The timer answers the request, not the syscall. All four reservations are held.
    assert_eq!(
        run_worker(&slots, ReadKey::Place("six".into()), |_| unreachable!()).await,
        Err(ProgramReadError::Busy)
    );
    release_fifth.send(()).unwrap();
    answer_fifth.await.unwrap().unwrap();
    assert_eq!(
        run_worker(&slots, ReadKey::Place("two".into()), |_| unreachable!()).await,
        Err(ProgramReadError::Busy)
    );
    for release in still_blocked {
        release.send(()).unwrap();
    }
}
