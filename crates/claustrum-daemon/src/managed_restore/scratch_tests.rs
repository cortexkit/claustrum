use std::collections::BTreeMap;

use cortexkit_restore::{answer::AnswerResult, call::Call, folder::Computer, run::Phase};
use credentials_core::test_support::TestTempDir;
use sha2::{Digest, Sha256};

use super::*;
use crate::managed_restore::{
    call::ManagedCall,
    plan::{
        AdmittedPlan, BackupSelection, RECOVERY_ENTRY, SIGNED_ENVELOPES_ENTRY,
        SIGNED_PAYLOADS_ENTRY, STORE_ENTRY,
    },
    step::VerifiedStep,
    test_support::{
        running_reply, with_restore_controls, RestoreEvent, TestDestination, BACKUP_DEVICE,
        COMMIT_HASH, MANIFEST_ID, RUN,
    },
};

const STORE: &str = "prepared-db";
const STORE_FILE: &str = "opaque.backup";
const STORE_BYTES: &[u8] = &[0x5a; 38_019];
const WRAPS: &str = "elsewhere/prepared-keys";
const WRAP_FILE: &str = "nested/synthetic-wrap";
const WRAP_BYTES: &[u8] = b"synthetic recovery file";
const EXTRA_WRAP: &[u8] = b"another synthetic recovery file";

struct Fixture {
    _root: TestTempDir,
    prepared: PathBuf,
    scratch: PathBuf,
    live: TestDestination,
    handoff: VerifiedHandoff,
}

impl Fixture {
    fn new(historical: bool) -> Self {
        let root = TestTempDir::new("managed-restore-scratch-fixture");
        let prepared_parent = root.join("prepared-parent");
        let prepared = prepared_parent.join("prepared");
        let scratch = root.join("scratch");
        create_private_directory_exclusive(&prepared_parent).unwrap();
        create_private_directory_exclusive(&prepared).unwrap();
        create_private_directory_exclusive(&scratch).unwrap();
        let live = TestDestination::new("scratch-live");
        let mut entries = vec![
            write_entry(
                &prepared,
                STORE_ENTRY,
                STORE,
                "store.db",
                "file",
                &[(STORE_FILE, STORE_BYTES)],
            ),
            write_entry(
                &prepared,
                RECOVERY_ENTRY,
                WRAPS,
                "recovery",
                "folder",
                &[(WRAP_FILE, WRAP_BYTES), ("other-wrap", EXTRA_WRAP)],
            ),
        ];
        fs::create_dir(prepared.join(WRAPS).join("empty")).unwrap();
        if historical {
            entries.extend([
                write_entry(
                    &prepared,
                    SIGNED_ENVELOPES_ENTRY,
                    "old-envelopes",
                    "signed-envelopes",
                    "folder",
                    &[("old-envelope", b"extra envelope bytes")],
                ),
                write_entry(
                    &prepared,
                    SIGNED_PAYLOADS_ENTRY,
                    "old-payloads",
                    "signed-payloads",
                    "folder",
                    &[("old-payload", b"extra payload bytes")],
                ),
            ]);
        }
        let ids = entries.iter().map(|entry| entry.id.clone()).collect();
        let original = Handoff::new(MODULE_ID, entries)
            .with_restore_run(RUN)
            .with_computer(Computer {
                machine_id: Some("synthetic-lost-machine".into()),
                ..Computer::default()
            });
        original.write(&prepared).unwrap();

        let destination = live.destination();
        let parsed = Call::parse([prepared.to_str().unwrap(), "--check", "--run", RUN]).unwrap();
        let call = ManagedCall::try_from(&parsed).unwrap();
        let mut reply = running_reply(Phase::Check, &prepared, &destination);
        let plan = reply.plan.as_mut().unwrap();
        plan.modules[0].entries = ids;
        reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
        let document = fs::read(prepared.join(DOCUMENT_NAME)).unwrap();
        reply.step.as_mut().unwrap().document_sha256 =
            Some(format!("{:x}", Sha256::digest(document)));
        let bytes = serde_json::to_vec(&reply).unwrap();
        let step = VerifiedStep::read(&call, &destination, Some(&bytes)).unwrap();
        let selection = BackupSelection::new(BACKUP_DEVICE, MANIFEST_ID, COMMIT_HASH);
        let plan = AdmittedPlan::admit(&step, &selection).unwrap();
        let handoff = VerifiedHandoff::open(&plan).unwrap();
        Self {
            _root: root,
            prepared,
            scratch,
            live,
            handoff,
        }
    }

    fn copy<T>(
        &self,
        visit: impl FnOnce(&VerifiedCopy) -> Result<T, Refusal>,
    ) -> (Result<T, Refusal>, bool) {
        with_verified_copy(Some(&self.scratch), &self.handoff, visit)
    }
}

fn write_entry(
    base: &Path,
    id: &str,
    folder: &str,
    to: &str,
    to_is: &str,
    files: &[(&str, &[u8])],
) -> FolderEntry {
    let files: BTreeMap<_, _> = files.iter().copied().collect();
    let mut listing = String::new();
    for (name, bytes) in files {
        let path = base.join(folder).join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        listing.push_str(&format!("{:x}  {name}\n", Sha256::digest(bytes)));
    }
    FolderEntry {
        to: Some(to.into()),
        to_is: Some(to_is.into()),
        digest: Some(format!("{:x}", Sha256::digest(listing))),
        ..FolderEntry::new(id, folder)
    }
}

fn assert_refusal(refusal: Refusal, code: &str, fixture: Option<&Fixture>) {
    let debug = format!("{refusal:?}");
    let answer = refusal.into_answer();
    assert_eq!(answer.result, AnswerResult::Refused);
    let mut wire = Vec::new();
    assert_eq!(answer.write_to(&mut wire).unwrap(), 1);
    let wire = String::from_utf8(wire).unwrap();
    let answer: serde_json::Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(answer["code"], code);
    assert!(answer.get("todo").is_none());
    assert!(answer.get("values").is_none());
    for text in [STORE_FILE, WRAP_FILE, RUN] {
        assert!(!wire.contains(text) && !debug.contains(text));
    }
    if let Some(fixture) = fixture {
        for path in [&fixture.prepared, &fixture.scratch] {
            let path = path.to_str().unwrap();
            assert!(!wire.contains(path) && !debug.contains(path));
        }
        let digest = fixture.handoff.store().0.digest.as_deref().unwrap();
        assert!(!wire.contains(digest) && !debug.contains(digest));
    }
}

fn children(path: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn assert_private(path: &Path, directory: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            if directory { 0o700 } else { 0o600 }
        );
    }
    #[cfg(windows)]
    subc_os::windows_acl::test_support::assert_owner_only(path, directory, true);
}

#[test]
fn verifies_only_two_copied_entries_with_original_digests_and_counts_their_bytes() {
    let fixture = Fixture::new(true);
    let original_document = fs::read(fixture.prepared.join(DOCUMENT_NAME)).unwrap();
    let live_bytes = fs::read(fixture.live.root().join("store.db")).unwrap();
    let sibling = fixture.scratch.join("unrelated");
    fs::write(&sibling, b"leave alone").unwrap();
    let ((result, cleanup_failed), events) = with_restore_controls(false, || {
        fixture.copy(|copy| {
            assert_eq!(
                copy.root().parent(),
                Some(fs::canonicalize(&fixture.scratch).unwrap().as_path())
            );
            assert_eq!(children(copy.root()), [DATABASE, RECOVERY, DOCUMENT_NAME]);
            assert_eq!(children(&copy.root().join(DATABASE)), [STORE_FILE]);
            assert_eq!(
                children(&copy.root().join(RECOVERY)),
                ["empty", "nested", "other-wrap"]
            );
            assert_eq!(copy.database(), copy.root().join(DATABASE).join(STORE_FILE));
            assert_eq!(fs::read(copy.database()).unwrap(), STORE_BYTES);
            assert_eq!(
                fs::read(copy.root().join(RECOVERY).join(WRAP_FILE)).unwrap(),
                WRAP_BYTES
            );
            assert_eq!(
                fs::read(copy.root().join(RECOVERY).join("other-wrap")).unwrap(),
                EXTRA_WRAP
            );
            let expected = (STORE_BYTES.len() + WRAP_BYTES.len() + EXTRA_WRAP.len()) as u64;
            assert_eq!(copy.copied_bytes(), expected);

            let local = Handoff::open(copy.root(), MODULE_ID).unwrap();
            assert!(local.restore_run.is_none());
            assert_eq!(local.entries.len(), 2);
            assert_eq!(local.entries[0].digest, fixture.handoff.store().0.digest);
            assert_eq!(local.entries[1].digest, fixture.handoff.recovery().0.digest);
            assert_private(copy.root(), true);
            assert_private(&copy.root().join(DATABASE), true);
            assert_private(&copy.root().join(RECOVERY).join("nested"), true);
            assert_private(copy.database(), false);
            assert_private(&copy.root().join(RECOVERY).join(WRAP_FILE), false);
            assert_private(&copy.root().join(DOCUMENT_NAME), false);
            Ok(copy.root().to_owned())
        })
    });
    assert!(!cleanup_failed);
    let removed = result.unwrap();
    assert!(!removed.exists());
    let (second, cleanup_failed) = fixture.copy(|copy| Ok(copy.root().to_owned()));
    assert_ne!(second.unwrap(), removed);
    assert!(!cleanup_failed);
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert_eq!(children(&fixture.scratch), ["unrelated"]);
    assert_eq!(fs::read(sibling).unwrap(), b"leave alone");
    assert_eq!(
        fs::read(fixture.prepared.join(DOCUMENT_NAME)).unwrap(),
        original_document
    );
    assert_eq!(
        fs::read(fixture.prepared.join(STORE).join(STORE_FILE)).unwrap(),
        STORE_BYTES
    );
    assert_eq!(
        fs::read(fixture.prepared.join(WRAPS).join(WRAP_FILE)).unwrap(),
        WRAP_BYTES
    );
    assert_eq!(
        fs::read(fixture.live.root().join("store.db")).unwrap(),
        live_bytes
    );
}

#[test]
fn refuses_missing_unsuitable_and_overlapping_scratch_parents() {
    let fixture = Fixture::new(false);
    let live_child = fixture.live.root().join("private-child");
    let prepared_child = fixture.prepared.join("private-child");
    create_private_directory_exclusive(&live_child).unwrap();
    create_private_directory_exclusive(&prepared_child).unwrap();
    let missing = fixture.scratch.join("missing");
    let regular_file = fixture.scratch.join("not-a-directory");
    fs::write(&regular_file, b"unrelated").unwrap();
    for parent in [
        None,
        Some(missing.as_path()),
        Some(regular_file.as_path()),
        Some(fixture.prepared.as_path()),
        fixture.prepared.parent(),
        Some(prepared_child.as_path()),
        Some(fixture.live.root()),
        Some(live_child.as_path()),
    ] {
        let (result, cleanup_failed) = with_verified_copy::<()>(parent, &fixture.handoff, |_| {
            panic!("a working copy should not be visited")
        });
        assert_refusal(result.unwrap_err(), "no_destination", Some(&fixture));
        assert!(!cleanup_failed);
    }
    assert!(children(&prepared_child).is_empty());
    assert!(children(&live_child).is_empty());
    assert_eq!(children(&fixture.scratch), ["not-a-directory"]);
}

#[test]
#[cfg(unix)]
fn refuses_public_and_symlinked_scratch_parents() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let fixture = Fixture::new(false);
    let public = fixture.scratch.join("public");
    create_private_directory_exclusive(&public).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
    let alias = fixture.scratch.join("alias");
    symlink(&fixture.prepared, &alias).unwrap();
    for parent in [&public, &alias] {
        let (result, failed) = with_verified_copy(Some(parent), &fixture.handoff, |_| Ok(()));
        assert_refusal(result.unwrap_err(), "no_destination", Some(&fixture));
        assert!(!failed);
    }
    assert!(children(&public).is_empty());
    assert!(!fixture.prepared.join("scratch").exists());
}

#[test]
fn changed_store_or_wrap_bytes_after_original_verification_refuse_before_visit() {
    for changed in [
        Path::new(STORE).join(STORE_FILE),
        Path::new(WRAPS).join(WRAP_FILE),
    ] {
        let fixture = Fixture::new(false);
        let source = fixture.prepared.join(changed);
        let live = fixture.live.root().join("store.db");
        let live_bytes = fs::read(&live).unwrap();
        let mut changed_bytes = fs::read(&source).unwrap();
        changed_bytes[0] ^= 0x01;
        fs::write(&source, &changed_bytes).unwrap();

        let ((result, failed), events) = with_restore_controls(false, || fixture.copy(|_| Ok(())));
        assert_refusal(result.unwrap_err(), "folder_unreadable", Some(&fixture));
        assert!(events.is_empty());
        assert!(!failed);
        assert!(children(&fixture.scratch).is_empty());
        assert_eq!(fs::read(&source).unwrap(), changed_bytes);
        assert_eq!(fs::read(live).unwrap(), live_bytes);
    }
}

#[test]
#[cfg(unix)]
fn never_copies_through_followed_or_hard_links_even_if_the_bytes_match() {
    use std::os::unix::fs::symlink;

    for symbolic in [false, true] {
        let fixture = Fixture::new(false);
        let source = fixture.prepared.join(WRAPS).join(WRAP_FILE);
        let matching = fixture.scratch.join("matching-bytes");
        fs::rename(&source, &matching).unwrap();
        if symbolic {
            symlink(&matching, &source).unwrap();
        } else {
            fs::hard_link(&matching, &source).unwrap();
        }
        let (result, failed) = fixture.copy(|_| Ok(()));
        assert_refusal(result.unwrap_err(), "folder_unreadable", Some(&fixture));
        assert!(!failed);
        assert_eq!(children(&fixture.scratch), ["matching-bytes"]);
        assert_eq!(fs::read(matching).unwrap(), WRAP_BYTES);
    }
}

#[test]
fn removal_failure_does_not_change_success_or_refusal() {
    let fixture = Fixture::new(false);
    for visitor_refuses in [false, true] {
        let ((result, failed), events) = with_restore_controls(true, || {
            fixture.copy(|_| {
                if visitor_refuses {
                    Err(Refusal::binding_changed())
                } else {
                    Ok(17)
                }
            })
        });
        assert!(failed);
        assert_eq!(events, [RestoreEvent::CopyVerified]);
        if visitor_refuses {
            assert_refusal(result.unwrap_err(), "plan_changed", Some(&fixture));
        } else {
            assert_eq!(result.unwrap(), 17);
        }
    }
    // Both failed removals left their own disposable copy, not a reused directory.
    assert_eq!(children(&fixture.scratch).len(), 2);

    fs::remove_file(fixture.prepared.join(STORE).join(STORE_FILE)).unwrap();
    let ((result, failed), events) = with_restore_controls(true, || fixture.copy(|_| Ok(())));
    assert!(failed);
    assert_refusal(result.unwrap_err(), "folder_unreadable", Some(&fixture));
    assert!(events.is_empty());
    assert_eq!(children(&fixture.scratch).len(), 3);
}

#[test]
fn a_new_prepared_directory_with_the_original_contents_still_needs_verification() {
    let fixture = Fixture::new(false);
    let original = fixture.prepared.with_file_name("original");
    fs::rename(&fixture.prepared, &original).unwrap();
    create_private_directory_exclusive(&fixture.prepared).unwrap();
    for child in children(&original) {
        fs::rename(original.join(&child), fixture.prepared.join(child)).unwrap();
    }
    // All digests still match. Only the identity of the prepared root changed.
    Handoff::open(&fixture.prepared, MODULE_ID)
        .unwrap()
        .verify()
        .unwrap();
    let (result, cleanup_failed) = fixture.copy::<()>(|_| panic!("a new root was not verified"));
    assert_refusal(result.unwrap_err(), "folder_unreadable", Some(&fixture));
    assert!(!cleanup_failed);
    assert!(children(&fixture.scratch).is_empty());
    assert!(fixture.prepared.join(STORE).join(STORE_FILE).is_file());
}

#[test]
fn visitor_refusal_also_removes_the_verified_copy() {
    let fixture = Fixture::new(false);
    let (result, failed) = fixture.copy::<()>(|_| Err(Refusal::binding_changed()));
    assert_refusal(result.unwrap_err(), "plan_changed", Some(&fixture));
    assert!(!failed);
    assert!(children(&fixture.scratch).is_empty());
}

#[test]
fn copying_refuses_size_overflow_and_distinguishes_full_disk_from_other_io() {
    let mut output = Vec::new();
    let mut total = u64::MAX - 1;
    copy_bytes(&mut b"a".as_slice(), &mut output, &mut total).unwrap();
    assert_eq!(total, u64::MAX);
    let refusal = copy_bytes(&mut b"b".as_slice(), &mut output, &mut total).unwrap_err();
    assert_refusal(refusal, "no_room", None);
    assert_eq!(output, b"a");

    struct RejectWrite(io::ErrorKind);
    impl Write for RejectWrite {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "synthetic private input"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for (kind, code) in [
        (io::ErrorKind::StorageFull, "no_room"),
        (io::ErrorKind::PermissionDenied, "recovery_write_failed"),
    ] {
        let mut total = 0;
        let refusal =
            copy_bytes(&mut b"a".as_slice(), &mut RejectWrite(kind), &mut total).unwrap_err();
        assert!(!format!("{refusal:?}").contains("synthetic private input"));
        assert_refusal(refusal, code, None);
        assert_eq!(total, 0);
    }
}
