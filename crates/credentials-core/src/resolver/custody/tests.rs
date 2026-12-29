use super::*;
use crate::{resolver, test_support::TestTempDir};

const ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";
const SCOPE: KeyScope = KeyScope([0x12; 16]);

const PENDING: &[u8] = b"version:2\nscope:12121212121212121212121212121212\npending\n";
const NAME: &[u8] = b"version:1\nmachine-id:0123456789abcdef0123456789abcdef\nscope:12121212121212121212121212121212\n";

fn name_record() -> KeyNameRecord {
    KeyNameRecord {
        machine_id: ID.parse().unwrap(),
        scope: SCOPE,
    }
}

#[test]
fn scoped_sources_are_exact_and_round_trip() {
    for (name, source) in [
        ("pending", None),
        ("keychain", Some(KeySource::Keychain)),
        ("credential-manager", Some(KeySource::CredentialManager)),
        ("secret-service", Some(KeySource::SecretService)),
        ("system-credential", Some(KeySource::SystemCredential)),
        ("password", Some(KeySource::Password)),
    ] {
        let expected = format!("version:2\nscope:12121212121212121212121212121212\n{name}\n");
        assert_eq!(
            encode_key_source_v2(SCOPE, source.as_ref()).unwrap(),
            expected.as_bytes()
        );
        assert_eq!(parse_v2(expected.as_bytes()), Some((SCOPE, source)));
    }
    assert!(encode_key_source_v2(
        SCOPE,
        Some(&KeySource::OperatorPath {
            path: "ignored".into()
        })
    )
    .is_err());

    let text = std::str::from_utf8(PENDING).unwrap();
    let mut bad_utf8 = PENDING.to_vec();
    bad_utf8[10] = 0xff;
    for (case, raw) in [
        (
            "file",
            text.replace("pending", "file:/elsewhere").into_bytes(),
        ),
        ("CRLF", text.replace('\n', "\r\n").into_bytes()),
        ("final LF", PENDING[..PENDING.len() - 1].to_vec()),
        ("uppercase scope", text.replace("1212", "A212").into_bytes()),
        ("short scope", text.replacen("1212", "121", 1).into_bytes()),
        ("nonhex scope", text.replace("1212", "g212").into_bytes()),
        ("UTF-8", bad_utf8),
        (
            "version",
            text.replace("version:2", "version:3").into_bytes(),
        ),
        ("backend", text.replace("pending", "other").into_bytes()),
        ("extra line", [PENDING, b"\n"].concat()),
        ("trailing bytes", [PENDING, b"x"].concat()),
        ("empty", vec![]),
    ] {
        assert!(
            matches!(parse_source(&raw), SourceRecord::Invalid { .. }),
            "{case}"
        );
        assert_eq!(parse_v2(PENDING), Some((SCOPE, None)), "control for {case}");
    }
}

#[test]
fn key_name_record_is_exact_and_round_trips() {
    assert_eq!(name_record().encode(), NAME);
    let text = std::str::from_utf8(NAME).unwrap();
    let mut bad_utf8 = NAME.to_vec();
    bad_utf8[10] = 0xff;
    for (case, raw) in [
        ("CRLF", text.replace('\n', "\r\n").into_bytes()),
        ("final LF", NAME[..NAME.len() - 1].to_vec()),
        ("uppercase scope", text.replace("1212", "A212").into_bytes()),
        ("short scope", text.replacen("1212", "121", 1).into_bytes()),
        ("nonhex scope", text.replace("1212", "g212").into_bytes()),
        (
            "bad machine ID",
            text.replace(ID, &ID.to_uppercase()).into_bytes(),
        ),
        ("UTF-8", bad_utf8),
        (
            "version",
            text.replace("version:1", "version:2").into_bytes(),
        ),
        (
            "field",
            text.replace("machine-id:", "identity:").into_bytes(),
        ),
        ("extra line", [NAME, b"\n"].concat()),
        ("trailing bytes", [NAME, b"x"].concat()),
        ("empty", vec![]),
    ] {
        assert_eq!(KeyNameRecord::decode(&raw), None, "{case}");
        assert_eq!(
            KeyNameRecord::decode(NAME),
            Some(name_record()),
            "control for {case}"
        );
    }
}

struct Fixture {
    root: TestTempDir,
    home: PathBuf,
    fleet: PathBuf,
    vault: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("custody-{label}-{}", std::process::id()));
        let home = root.canonicalize().unwrap().join("share");
        let fleet = home.join("cortexkit");
        let vault = fleet.join(crate::contract::MODULE_ID);
        resolver::ensure_vault_dir(&fleet).unwrap();
        Self {
            root,
            home,
            fleet,
            vault,
        }
    }

    fn put_name(&self, raw: &[u8]) {
        let path = self.fleet.join(KEY_NAME);
        if path.exists() {
            fs::write(path, raw).unwrap();
        } else {
            resolver::write_key_file(&path, raw).unwrap();
        }
    }

    fn put_machine(&self, raw: &[u8]) {
        fs::write(self.fleet.join(MACHINE_ID), raw).unwrap();
    }

    fn put_source(&self, raw: &[u8]) {
        fs::create_dir_all(&self.vault).unwrap();
        fs::write(self.vault.join(KEY_SOURCE), raw).unwrap();
    }

    fn read(&self, path: &Path) -> Custody {
        let CustodyRead::Checked(custody) = read_custody(path, Some(&self.home)) else {
            panic!("a supplied data home must give checked custody");
        };
        custody
    }

    fn custody(&self) -> Custody {
        self.read(&self.vault)
    }
}

#[test]
fn machine_id_allows_exactly_one_optional_lf() {
    let f = Fixture::new("machine-id");
    f.put_name(NAME);
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::MachineIdAbsent)
    );
    for ending in ["\r\n", "\n\n", " "] {
        f.put_machine(format!("{ID}{ending}").as_bytes());
        assert_eq!(
            f.custody().key_name(),
            KeyNameState::Unsafe(KeyNameUnsafe::MachineIdDamaged)
        );
        f.put_machine(format!("{ID}\n").as_bytes());
        assert_eq!(
            f.custody().key_name(),
            KeyNameState::Matching(name_record())
        );
    }
    for damaged in [ID.to_uppercase(), ID[..ID.len() - 1].into()] {
        f.put_machine(damaged.as_bytes());
        assert_eq!(
            f.custody().key_name(),
            KeyNameState::Unsafe(KeyNameUnsafe::MachineIdDamaged)
        );
        f.put_machine(ID.as_bytes());
        assert_eq!(
            f.custody().key_name(),
            KeyNameState::Matching(name_record())
        );
    }
    f.put_machine(OTHER_ID.as_bytes());
    assert_eq!(f.custody().key_name(), KeyNameState::None);
}

#[test]
fn record_table_distinguishes_scope_source_and_repairability() {
    let f = Fixture::new("table");
    assert!(matches!(f.custody().state(), CustodyState::Absent));
    f.put_source(b"version:1\r\npassword");
    assert_eq!(
        f.custody().state(),
        &CustodyState::Selected(KeySource::Password)
    );
    f.put_source(PENDING);
    assert_eq!(f.custody().state(), &CustodyState::Pending);
    assert_eq!(f.custody().scope(), Some(SCOPE));
    assert!(matches!(f.custody().source_object(), SourceObject::Regular(raw) if raw == PENDING));

    f.put_name(NAME);
    assert!(matches!(
        f.custody().state(),
        CustodyState::Invalid {
            recoverable: false,
            ..
        }
    ));
    let selected = encode_key_source_v2(SCOPE, Some(&KeySource::Password)).unwrap();
    f.put_source(&selected);
    assert_eq!(
        f.custody().state(),
        &CustodyState::Selected(KeySource::Password)
    );
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::MachineIdAbsent)
    );

    f.put_machine(ID.as_bytes());
    assert_eq!(
        f.custody().state(),
        &CustodyState::Selected(KeySource::Password)
    );
    fs::remove_dir_all(&f.vault).unwrap();
    assert!(f.custody().is_ordinary());
    assert_eq!(f.custody().scope(), Some(SCOPE));
    assert_eq!(f.custody().state(), &CustodyState::Pending);
    assert!(matches!(f.custody().source_object(), SourceObject::Absent));

    for wrong in [
        &b"version:1\npassword\n"[..],
        b"version:1\nunknown\n",
        b"version:2\nscope:broken\npending\n",
        b"version:2\nscope:ffffffffffffffffffffffffffffffff\npending\n",
        b"",
    ] {
        f.put_source(wrong);
        assert_eq!(f.custody().scope(), Some(SCOPE));
        assert!(matches!(
            f.custody().state(),
            CustodyState::Invalid {
                recoverable: true,
                not_this_computer: true,
                ..
            }
        ));
    }
    f.put_source(b"version:3\nunknown\n");
    assert!(matches!(
        f.custody().state(),
        CustodyState::Invalid {
            recoverable: false,
            not_this_computer: false,
            ..
        }
    ));
    fs::remove_file(f.vault.join(KEY_SOURCE)).unwrap();
    fs::create_dir(f.vault.join(KEY_SOURCE)).unwrap();
    assert!(matches!(
        f.custody().state(),
        CustodyState::Invalid {
            recoverable: false,
            not_this_computer: false,
            ..
        }
    ));
    assert!(matches!(f.custody().source_object(), SourceObject::NonRegular(kind) if kind.is_dir()));

    fs::remove_dir(f.vault.join(KEY_SOURCE)).unwrap();
    f.put_machine(OTHER_ID.as_bytes());
    for (raw, recoverable) in [
        (&b""[..], true),
        (b"version:1\nfile:relative\n", true),
        (b"version:2\npassword\n", false),
        (b"version:3\npassword\n", false),
    ] {
        f.put_source(raw);
        assert_eq!(f.custody().scope(), None);
        assert!(
            matches!(f.custody().state(), CustodyState::Invalid { recoverable: r, not_this_computer: false, .. } if *r == recoverable)
        );
    }
}

#[cfg(unix)]
#[test]
fn rights_and_record_objects_precede_machine_comparison() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let f = Fixture::new("rights");
    let name = f.fleet.join(KEY_NAME);
    let id = f.fleet.join(MACHINE_ID);
    f.put_name(NAME);
    f.put_machine(OTHER_ID.as_bytes());
    assert_eq!(f.custody().key_name(), KeyNameState::None);
    fs::set_permissions(&name, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::NotOwnerOnly)
    );
    fs::set_permissions(&name, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(f.custody().key_name(), KeyNameState::None);

    f.put_name(b"malformed");
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::Malformed)
    );
    f.put_name(NAME);
    fs::remove_file(&id).unwrap();
    let real_id = f.root.join("real-id");
    fs::write(&real_id, ID.as_bytes()).unwrap();
    symlink(&real_id, &id).unwrap();
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::MachineIdDamaged)
    );
    fs::remove_file(&id).unwrap();
    fs::create_dir(&id).unwrap();
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::MachineIdDamaged)
    );
    fs::remove_dir(&id).unwrap();
    f.put_machine(ID.as_bytes());
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Matching(name_record())
    );

    let real_name = f.root.join("real-name");
    fs::rename(&name, &real_name).unwrap();
    symlink(&real_name, &name).unwrap();
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::NotRegular)
    );
    fs::remove_file(&real_name).unwrap();
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::NotRegular)
    );
    fs::remove_file(&name).unwrap();
    fs::create_dir(&name).unwrap();
    assert_eq!(
        f.custody().key_name(),
        KeyNameState::Unsafe(KeyNameUnsafe::NotRegular)
    );
    fs::remove_dir(&name).unwrap();
    assert_eq!(f.custody().key_name(), KeyNameState::None);
}

#[cfg(unix)]
#[test]
fn linked_authorities_do_not_count_even_with_private_valid_targets() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new("linked-authority");
    f.put_name(NAME);
    f.put_machine(ID.as_bytes());
    for (record, cause) in [
        (KEY_NAME, KeyNameUnsafe::NotRegular),
        (MACHINE_ID, KeyNameUnsafe::MachineIdDamaged),
    ] {
        let path = f.fleet.join(record);
        let target = f.root.join(record);
        cortexkit_lease::protect_file(&path).unwrap();
        let good = f.custody();
        assert_eq!(good.scope(), Some(SCOPE));
        assert_eq!(good.state(), &CustodyState::Pending);

        fs::rename(&path, &target).unwrap();
        symlink(&target, &path).unwrap();
        let linked = f.custody();
        assert_eq!(linked.scope(), None);
        assert_eq!(linked.key_name(), KeyNameState::Unsafe(cause));
        assert!(matches!(
            linked.state(),
            CustodyState::Invalid {
                recoverable: false,
                ..
            }
        ));
        fs::remove_file(&path).unwrap();
        fs::rename(&target, &path).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn ordinary_folder_compares_canonical_locations_but_reads_at_data_home() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new("ordinary");
    f.put_name(NAME);
    f.put_machine(ID.as_bytes());
    let alias = f.root.join("root-alias");
    symlink(&f.fleet, &alias).unwrap();
    assert_eq!(
        f.read(&alias.join(crate::contract::MODULE_ID)).scope(),
        Some(SCOPE)
    );
    let elsewhere = f.root.join("other");
    fs::create_dir(&elsewhere).unwrap();
    assert_eq!(f.read(&elsewhere).scope(), None);
    assert!(matches!(
        f.read(&elsewhere.join("missing").join("vault")).state(),
        CustodyState::Invalid {
            recoverable: false,
            ..
        }
    ));

    let target = elsewhere.join("real-vault");
    fs::create_dir(&target).unwrap();
    symlink(&target, &f.vault).unwrap();
    for spelling in [&f.vault, &target] {
        assert_eq!(f.read(spelling).scope(), Some(SCOPE));
    }
    fs::rename(f.fleet.join(KEY_NAME), elsewhere.join(KEY_NAME)).unwrap();
    fs::rename(f.fleet.join(MACHINE_ID), elsewhere.join(MACHINE_ID)).unwrap();
    for spelling in [&f.vault, &target] {
        assert_eq!(f.read(spelling).scope(), None);
        assert!(f.read(spelling).is_ordinary());
    }
}

#[cfg(unix)]
#[test]
fn only_legacy_links_without_key_name_authority_are_followed() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new("source-link");
    fs::create_dir(&f.vault).unwrap();
    let target = f.root.join("record");
    fs::write(&target, b"version:1\r\npassword").unwrap();
    symlink(&target, f.vault.join(KEY_SOURCE)).unwrap();
    assert_eq!(
        f.custody().state(),
        &CustodyState::Selected(KeySource::Password)
    );
    assert_eq!(
        resolver::read_key_source(&f.vault).unwrap(),
        Some(KeySource::Password)
    );
    f.put_name(NAME);
    assert!(matches!(f.custody().state(), CustodyState::Invalid { .. }));
    f.put_machine(ID.as_bytes());
    assert!(matches!(
        f.custody().state(),
        CustodyState::Invalid {
            recoverable: false,
            ..
        }
    ));
    f.put_machine(OTHER_ID.as_bytes());
    assert_eq!(
        f.custody().state(),
        &CustodyState::Selected(KeySource::Password)
    );
    fs::write(&target, PENDING).unwrap();
    assert!(matches!(
        f.custody().state(),
        CustodyState::Invalid {
            recoverable: false,
            ..
        }
    ));
    assert!(matches!(f.custody().source_object(), SourceObject::Link));
    assert!(resolver::read_key_source(&f.vault).is_err());
    fs::remove_file(&target).unwrap();
    assert!(resolver::read_key_source(&f.vault).is_err());
}

#[test]
fn unscoped_entry_points_refuse_v2_before_reading_or_writing_an_operator_file() {
    let f = Fixture::new("legacy-guard");
    let path = f.root.join("operator-key");
    let config = resolver::ResolverConfig {
        data_dir: f.vault.clone(),
        source: KeySource::OperatorPath { path: path.clone() },
    };
    for raw in [
        PENDING.to_vec(),
        encode_key_source_v2(SCOPE, Some(&KeySource::Password)).unwrap(),
    ] {
        f.put_source(&raw);
        assert!(matches!(
            resolver::bootstrap(&config),
            Err(MasterKeyError::KeySourceInvalid(_))
        ));
        assert!(!path.exists());
        assert!(matches!(
            resolver::resolve(&config, None),
            Err(MasterKeyError::KeySourceInvalid(_))
        ));
        assert_eq!(fs::read(f.vault.join(KEY_SOURCE)).unwrap(), raw);
    }
    fs::remove_file(f.vault.join(KEY_SOURCE)).unwrap();
    let key = resolver::bootstrap(&config).unwrap();
    assert_eq!(
        resolver::resolve(&config, None).unwrap().key_id(),
        key.key_id()
    );
}
