#![cfg(any(target_os = "linux", target_os = "macos", windows))]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::test_support::TestTempDir;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const ID: &str = "0123456789abcdef0123456789abcdef";
const STAMP: &str = "cortexkit.before-99999999-999999";

struct Fixture {
    _root: TestTempDir,
    home: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("copied-separate-{label}-{}", std::process::id()));
        let home = root.canonicalize().unwrap();
        fs::create_dir(home.join("share")).unwrap();
        Self { _root: root, home }
    }

    fn data(&self) -> PathBuf {
        self.home.join("share")
    }

    fn command(&self) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")));
        isolated_cli::isolate_in(&mut command, &self.home);
        command.arg("copied");
        command
    }

    fn separate(&self, folder: &Path, record: &Path, id: &str) -> Command {
        let mut command = self.command();
        command
            .arg("--separate")
            .arg(folder)
            .arg("--record")
            .arg(record)
            .args(["--machine-id", id, "--json"]);
        command
    }
}

fn assert_reply(output: Output, code: i32, stdout: &[u8]) {
    assert_eq!(output.status.code(), Some(code));
    assert_eq!(output.stdout, stdout);
    assert!(output.stderr.is_empty());
}

#[test]
fn copied_separate_checks_only_the_exact_argument_shape() {
    let f = Fixture::new("shape");
    for args in [
        &[][..],
        &["--separate", "folder", "--json"],
        &["--check", "--json", "extra"],
        &[
            "--separate",
            "folder",
            "--record",
            "file",
            "--machine-id",
            "id",
        ],
        &[
            "--separate",
            "folder",
            "--record",
            "file",
            "--machine-id",
            "id",
            "--json",
            "extra",
        ],
        &[
            "--separate",
            "folder",
            "--machine-id",
            "id",
            "--record",
            "file",
            "--json",
        ],
        &[
            "--separate",
            "folder",
            "--record-file",
            "file",
            "--machine-id",
            "id",
            "--json",
        ],
        &[
            "--separate",
            "folder",
            "--record",
            "file",
            "--machine",
            "id",
            "--json",
        ],
        &[
            "--separate",
            "folder",
            "--record",
            "file",
            "--machine-id",
            "id",
            "--text",
        ],
        &[
            "--check",
            "folder",
            "--record",
            "file",
            "--machine-id",
            "id",
            "--json",
        ],
    ] {
        assert_reply(f.command().args(args).output().unwrap(), 2, b"");
    }
    assert_reply(
        f.command().args(["--check", "--json"]).output().unwrap(),
        1,
        b"",
    );
    assert_eq!(fs::read_dir(f.data()).unwrap().count(), 0);
}

#[cfg(windows)]
#[test]
fn copied_separate_is_unsupported_on_windows_without_inspecting_values() {
    let f = Fixture::new("windows");
    let prepared = f.data().join(STAMP);
    let folder = prepared.join("claustrum");
    let record = prepared.join("vault-key-name");
    fs::create_dir_all(&folder).unwrap();
    let original = f.data().join("cortexkit/claustrum");
    fs::create_dir_all(&original).unwrap();
    fs::write(original.join("key-source"), b"not a custody record").unwrap();
    for (folder, record, id) in [
        (folder.as_path(), record.as_path(), ID),
        (Path::new("--machine-id"), Path::new(".."), "bad\n"),
    ] {
        assert_reply(f.separate(folder, record, id).output().unwrap(), 54, b"");
    }
    assert_eq!(fs::read_dir(prepared).unwrap().count(), 1);
    assert_eq!(fs::read_dir(folder).unwrap().count(), 0);
    assert_eq!(
        fs::read(original.join("key-source")).unwrap(),
        b"not a custody record"
    );
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::{
        collections::BTreeMap,
        ffi::OsStr,
        os::unix::{
            ffi::OsStrExt,
            fs::{symlink, MetadataExt, PermissionsExt},
        },
        sync::Barrier,
        time::SystemTime,
    };

    fn private_dir(path: &Path) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn prepared(data: &Path, name: &str) -> (PathBuf, PathBuf) {
        let root = data.join(name);
        let folder = root.join("claustrum");
        private_dir(&root);
        private_dir(&folder);
        (folder, root.join("vault-key-name"))
    }

    fn put(path: &Path, bytes: impl AsRef<[u8]>) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    type Snapshot = BTreeMap<PathBuf, (u32, SystemTime, Vec<u8>)>;

    fn snapshot(path: &Path) -> Snapshot {
        fn visit(path: &Path, entries: &mut Snapshot) {
            let metadata = fs::symlink_metadata(path).unwrap();
            let contents = if metadata.is_file() && metadata.mode() & 0o400 != 0 {
                fs::read(path).unwrap()
            } else if metadata.is_symlink() {
                fs::read_link(path).unwrap().as_os_str().as_bytes().to_vec()
            } else {
                Vec::new()
            };
            entries.insert(
                path.into(),
                (metadata.mode(), metadata.modified().unwrap(), contents),
            );
            if metadata.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    visit(&entry.unwrap().path(), entries);
                }
            }
        }
        let mut entries = BTreeMap::new();
        visit(path, &mut entries);
        entries
    }

    fn scope_of(folder: &Path, record: &Path, id: &str) -> String {
        let source = folder.join("key-source");
        let bytes = fs::read_to_string(&source).unwrap();
        let scope = bytes
            .strip_prefix("version:2\nscope:")
            .unwrap()
            .strip_suffix("\npending\n")
            .unwrap();
        assert_eq!(scope.len(), 32);
        assert!(scope
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(
            fs::read_to_string(record).unwrap(),
            format!("version:1\nmachine-id:{id}\nscope:{scope}\n")
        );
        for path in [&source, record] {
            assert_eq!(fs::symlink_metadata(path).unwrap().mode() & 0o7777, 0o600);
        }
        assert_eq!(fs::read_dir(folder).unwrap().count(), 1);
        scope.into()
    }

    #[test]
    fn copied_separate_writes_only_the_two_private_records_in_a_linked_data_home() {
        let f = Fixture::new("linked-data-home");
        let live = f.data().join("cortexkit");
        let live_folder = f.home.join("linked-vault");
        private_dir(&live);
        private_dir(&live_folder);
        symlink(&live_folder, live.join("claustrum")).unwrap();
        let old_scope = "11111111111111111111111111111111";
        let other_scope = "22222222222222222222222222222222";
        put(
            &live_folder.join("key-source"),
            format!("version:2\nscope:{old_scope}\nkeychain\n"),
        );
        put(
            &live.join("vault-key-name"),
            format!("version:1\nmachine-id:{ID}\nscope:{other_scope}\n"),
        );
        put(&live_folder.join("store.db"), b"not a database");
        let before = (snapshot(&live), snapshot(&live_folder));

        let link = f.home.join("via-link");
        symlink(&f.home, &link).unwrap();
        let mut scopes = Vec::new();
        for name in [STAMP, "cortexkit.before-00000000-000000"] {
            let (folder, record) = prepared(&f.data(), name);
            let unrelated = record.with_file_name("another-module");
            private_dir(&unrelated);
            put(&unrelated.join("state"), b"unrelated prepared data");
            let unrelated_before = snapshot(&unrelated);
            let alias_folder = link.join("share").join(name).join("claustrum");
            assert_reply(
                f.separate(&alias_folder, &record, ID).output().unwrap(),
                0,
                b"{\"separate\":true}\n",
            );
            scopes.push(scope_of(&folder, &record, ID));
            assert_eq!(snapshot(&unrelated), unrelated_before);
            assert_eq!(fs::read_dir(record.parent().unwrap()).unwrap().count(), 3);
            let done = snapshot(record.parent().unwrap());
            assert_reply(f.separate(&folder, &record, ID).output().unwrap(), 1, b"");
            assert_eq!(snapshot(record.parent().unwrap()), done);
        }
        assert_ne!(scopes[0], scopes[1]);
        for scope in scopes {
            assert_ne!(scope, old_scope);
            assert_ne!(scope, other_scope);
        }
        assert_eq!((snapshot(&live), snapshot(&live_folder)), before);
    }

    #[test]
    fn copied_separate_rejects_bad_names_and_values_without_writing() {
        let f = Fixture::new("bad-values");
        for name in [
            "cortexkit.before-1234567-123456",
            "cortexkit.before-123456789-123456",
            "cortexkit.before-12345678-12345",
            "cortexkit.before-12345678-1234567",
            "cortexkit.before-1234567a-123456",
            "cortexkit.before-1234567９-123456",
            "cortexkit.before-12345678123456",
            "cortexkit.before-12345678-123456-suffix",
        ] {
            let (folder, record) = prepared(&f.data(), name);
            assert_reply(f.separate(&folder, &record, ID).output().unwrap(), 1, b"");
        }
        let (folder, record) = prepared(&f.data(), STAMP);
        let parent = folder.parent().unwrap();
        private_dir(&parent.join("other-vault"));
        let (_, sibling_record) = prepared(&f.data(), "cortexkit.before-99999999-999998");
        let other_data = f.home.join("other-data");
        private_dir(&other_data);
        let (other_folder, other_record) = prepared(&other_data, STAMP);
        let current = parent.join("./claustrum");
        let traversal = folder.join("../claustrum");
        let record_traversal = folder.join("../vault-key-name");
        let before = (snapshot(&f.data()), snapshot(&other_data));
        for (dir, file, id) in [
            (Path::new("claustrum"), record.as_path(), ID),
            (current.as_path(), record.as_path(), ID),
            (traversal.as_path(), record.as_path(), ID),
            (&parent.join("other-vault"), record.as_path(), ID),
            (other_folder.as_path(), other_record.as_path(), ID),
            (folder.as_path(), Path::new("vault-key-name"), ID),
            (folder.as_path(), record_traversal.as_path(), ID),
            (folder.as_path(), &parent.join("key-name"), ID),
            (folder.as_path(), other_record.as_path(), ID),
            (folder.as_path(), sibling_record.as_path(), ID),
            (folder.as_path(), record.as_path(), &format!("{ID}\n")),
            (folder.as_path(), record.as_path(), &ID.to_uppercase()),
            (folder.as_path(), record.as_path(), "--record"),
        ] {
            assert_reply(f.separate(dir, file, id).output().unwrap(), 1, b"");
        }
        assert_eq!((snapshot(&f.data()), snapshot(&other_data)), before);
    }

    #[test]
    fn copied_separate_refuses_unsafe_or_occupied_targets_without_writing() {
        for case in [
            "live",
            "alias",
            "live-root-not-sibling",
            "live-vault-overlap",
            "live-vault-inside",
            "shared-root",
            "shared-folder",
            "nonempty",
            "root-link",
            "vault-link",
            "source-link",
            "name-link",
            "source",
            "name",
            "key-folder",
            "missing-folder",
        ] {
            let f = Fixture::new(case);
            let (mut folder, mut record) = prepared(&f.data(), STAMP);
            let parent = folder.parent().unwrap();
            match case {
                "live" => {
                    let live = f.data().join("cortexkit");
                    fs::rename(parent, &live).unwrap();
                    folder = live.join("claustrum");
                    record = live.join("vault-key-name");
                }
                "alias" => {
                    let live = f.data().join("cortexkit");
                    private_dir(&live);
                    symlink(&folder, live.join("claustrum")).unwrap();
                }
                "live-root-not-sibling" => {
                    let target = f.home.join("live-root");
                    private_dir(&target);
                    symlink(&target, f.data().join("cortexkit")).unwrap();
                }
                "live-vault-overlap" => {
                    let live = f.data().join("cortexkit");
                    private_dir(&live);
                    symlink(f.data(), live.join("claustrum")).unwrap();
                }
                "live-vault-inside" => {
                    let live = f.data().join("cortexkit");
                    private_dir(&live);
                    let vault = parent.join("elsewhere");
                    private_dir(&vault);
                    symlink(&vault, live.join("claustrum")).unwrap();
                }
                "shared-root" => {
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o750)).unwrap()
                }
                "shared-folder" => {
                    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap()
                }
                "nonempty" => put(&folder.join(".hidden"), b"not empty"),
                "root-link" => {
                    let target = f.data().join("target");
                    fs::rename(parent, &target).unwrap();
                    symlink(&target, parent).unwrap();
                }
                "vault-link" => {
                    let target = parent.join("target");
                    fs::rename(&folder, &target).unwrap();
                    symlink(&target, &folder).unwrap();
                }
                "source-link" => symlink("missing", folder.join("key-source")).unwrap(),
                "name-link" => symlink("missing", &record).unwrap(),
                "source" => put(&folder.join("key-source"), b"version:1\nkeychain\n"),
                "name" => put(&record, b"existing"),
                "key-folder" => private_dir(&parent.join("claustrum-key")),
                "missing-folder" => fs::remove_dir(&folder).unwrap(),
                _ => unreachable!(),
            }
            let before = snapshot(&f.data());
            assert_reply(f.separate(&folder, &record, ID).output().unwrap(), 1, b"");
            assert_eq!(snapshot(&f.data()), before, "{case}");
        }
    }

    #[test]
    fn copied_separate_advises_on_operator_paths_but_never_opens_or_compares_them() {
        for (label, original, override_set, advise) in [
            ("original-file", "file", None, true),
            ("env-only", "native", Some("missing"), true),
            ("both-file", "file", Some("missing"), true),
            ("empty-env", "native", Some(""), false),
            ("v2-pending", "pending", None, false),
            ("absent", "absent", None, false),
            ("missing-live-folder", "missing", None, false),
        ] {
            let f = Fixture::new(label);
            let live = f.data().join("cortexkit/claustrum");
            private_dir(live.parent().unwrap());
            if original != "missing" {
                private_dir(&live);
            }
            let source = live.join("key-source");
            match original {
                // A directory cannot supply a key but is a valid absolute path in the record.
                "file" => put(&source, format!("version:1\nfile:{}\n", f.data().display())),
                "native" => put(&source, b"version:1\nkeychain\n"),
                "pending" => put(&source, format!("version:2\nscope:{ID}\npending\n")),
                _ => (),
            }
            let (folder, record) = prepared(&f.data(), STAMP);
            let before = snapshot(live.parent().unwrap());
            let mut command = f.separate(&folder, &record, ID);
            if let Some(value) = override_set {
                command.env("CK_MASTER_KEY_PATH", value);
            }
            assert_reply(
                command.output().unwrap(),
                0,
                if advise {
                    b"{\"separate\":true,\"operator_key\":true}\n"
                } else {
                    b"{\"separate\":true}\n"
                },
            );
            scope_of(&folder, &record, ID);
            assert_eq!(snapshot(live.parent().unwrap()), before);
        }
    }

    #[test]
    fn copied_separate_rejects_invalid_original_records_even_with_an_override() {
        for leaf in ["key-source", "vault-key-name"] {
            for case in ["link", "dangling", "directory", "unreadable", "malformed"] {
                let f = Fixture::new(&format!("original-{leaf}-{case}"));
                let live = f.data().join("cortexkit");
                let vault = live.join("claustrum");
                private_dir(&live);
                private_dir(&vault);
                let (path, valid) = if leaf == "key-source" {
                    (vault.join(leaf), "version:1\nkeychain\n".to_owned())
                } else {
                    (
                        live.join(leaf),
                        format!("version:1\nmachine-id:{ID}\nscope:{ID}\n"),
                    )
                };
                match case {
                    "link" => {
                        let target = live.join("target");
                        put(&target, &valid);
                        symlink(&target, &path).unwrap();
                    }
                    "dangling" => symlink("missing", &path).unwrap(),
                    "directory" => private_dir(&path),
                    "unreadable" => {
                        put(&path, &valid);
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
                        if fs::File::open(&path).is_ok() {
                            // A privileged runner can read a chmod-000 file.
                            continue;
                        }
                    }
                    "malformed" => put(&path, b"version:9\n"),
                    _ => unreachable!(),
                }
                let (folder, record) = prepared(&f.data(), STAMP);
                let before = snapshot(&f.data());
                for override_set in [false, true] {
                    let mut command = f.separate(&folder, &record, ID);
                    if override_set {
                        command.env("CK_MASTER_KEY_PATH", OsStr::from_bytes(b"not-utf8-\xff"));
                    }
                    assert_reply(command.output().unwrap(), 1, b"");
                    assert_eq!(snapshot(&f.data()), before, "{leaf}: {case}");
                }
            }
        }
    }

    #[test]
    fn copied_separate_competing_processes_cannot_both_succeed() {
        let f = Fixture::new("race");
        let (folder, record) = prepared(&f.data(), STAMP);
        let ids = [ID, "ffffffffffffffffffffffffffffffff"];
        let ready = Barrier::new(2);
        let replies = std::thread::scope(|scope| {
            let children = ids.map(|id| {
                let mut command = f.separate(&folder, &record, id);
                let ready = &ready;
                scope.spawn(move || {
                    ready.wait();
                    command.output().unwrap()
                })
            });
            children.map(|child| child.join().unwrap())
        });
        let mut winner = None;
        for (id, reply) in ids.into_iter().zip(replies) {
            if reply.status.success() {
                assert!(winner.replace(id).is_none());
                assert_reply(reply, 0, b"{\"separate\":true}\n");
            } else {
                assert_reply(reply, 1, b"");
            }
        }
        if let Some(id) = winner {
            scope_of(&folder, &record, id);
        }
        let after = snapshot(&f.data());
        assert_reply(f.separate(&folder, &record, ID).output().unwrap(), 1, b"");
        assert_eq!(snapshot(&f.data()), after);
    }
}
