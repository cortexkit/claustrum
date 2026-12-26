//! Opt-in real OS custody tests. CI must set CK_NATIVE_STORE_TESTS=1: an unavailable
//! store is then a failure, not a successful skip. Linux lock testing additionally
//! requires a disposable bus/keyring so it cannot lock a developer's login keyring.
//! macOS tests require the GitHub Actions runner's disposable keychain.
#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod native {
    use credentials_core::{
        key::MasterKey,
        resolver::{self, KeySlot, KeySource, MasterKeyStore, ResolverConfig},
    };
    use std::path::{Path, PathBuf};

    fn require_enabled() {
        assert_eq!(
            std::env::var("CK_NATIVE_STORE_TESTS").as_deref(),
            Ok("1"),
            "native custody tests require CK_NATIVE_STORE_TESTS=1 and an available OS store"
        );
    }

    #[cfg(target_os = "macos")]
    fn require_disposable_keychain() -> PathBuf {
        assert_eq!(
            std::env::var("GITHUB_ACTIONS").as_deref(),
            Ok("true"),
            "macOS native custody tests require a disposable GitHub Actions runner"
        );
        let runner_temp = std::fs::canonicalize(
            std::env::var_os("RUNNER_TEMP").expect("GitHub Actions runner temp directory required"),
        )
        .expect("runner temp directory must exist");
        let keychain = std::fs::canonicalize(
            std::env::var_os("CK_NATIVE_STORE_KEYCHAIN").expect("disposable keychain required"),
        )
        .expect("disposable keychain must exist");
        assert!(
            keychain.starts_with(runner_temp)
                && keychain.ends_with("claustrum-native.keychain-db")
                && keychain.is_file(),
            "expected the disposable keychain in the runner temp directory"
        );

        // `security add-generic-password -w` takes the next argument as the password,
        // so the production stdin write needs the disposable keychain as the default.
        // Check that and the read/delete search order before accessing any slot.
        for command in ["default-keychain", "list-keychains"] {
            let output = std::process::Command::new("/usr/bin/security")
                .arg(command)
                .output()
                .expect("could not run security");
            assert!(output.status.success(), "security {command} failed");
            let paths = std::str::from_utf8(&output.stdout).expect("non-UTF-8 keychain list");
            let first = paths
                .lines()
                .next()
                .and_then(|line| line.trim().strip_prefix('"')?.strip_suffix('"'))
                .expect("missing quoted keychain path");
            assert_eq!(
                std::fs::canonicalize(first).expect("selected keychain must exist"),
                keychain,
                "security {command} must select the disposable keychain first"
            );
        }
        keychain
    }

    struct Fixture {
        dir: PathBuf,
        source: KeySource,
        clean_store: bool,
    }
    impl Fixture {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::getrandom(&mut random).unwrap();
            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            let dir =
                std::env::temp_dir().join(format!("ck-native-{}-{suffix}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Self {
                dir,
                clean_store: true,
                #[cfg(target_os = "linux")]
                source: KeySource::SecretService,
                #[cfg(target_os = "macos")]
                source: KeySource::Keychain,
                #[cfg(windows)]
                source: KeySource::CredentialManager,
            }
        }
        fn config(&self) -> ResolverConfig {
            ResolverConfig {
                data_dir: self.dir.clone(),
                source: self.source.clone(),
            }
        }
        fn cleanup(&self) -> Result<(), resolver::MasterKeyError> {
            let backend = self.source.backend();
            // Attempt both removals even if the first fails.
            let current = backend.clear_slot(&self.dir, KeySlot::Current);
            let next = backend.clear_slot(&self.dir, KeySlot::Next);
            current.and(next)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if self.clean_store {
                if let Err(error) = self.cleanup() {
                    eprintln!(
                        "native test cleanup failed for {}: {error}",
                        self.dir.display()
                    );
                }
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn id(
        store: &dyn MasterKeyStore,
        dir: &Path,
        slot: KeySlot,
    ) -> Option<credentials_core::key::KeyId> {
        store.load_slot(dir, slot).unwrap().map(|key| key.key_id())
    }

    pub fn round_trip() {
        require_enabled();
        #[cfg(target_os = "macos")]
        require_disposable_keychain();
        let fixture = Fixture::new();
        let config = fixture.config();
        let store = fixture.source.backend();
        assert!(store
            .load_slot(&fixture.dir, KeySlot::Current)
            .unwrap()
            .is_none());
        assert!(store
            .load_slot(&fixture.dir, KeySlot::Next)
            .unwrap()
            .is_none());
        let missing = resolver::resolve(&config, None).unwrap_err();
        assert!(matches!(missing, resolver::MasterKeyError::NotBootstrapped));
        assert!(missing.to_string().contains("ck auth bootstrap"));
        assert!(missing.to_string().contains("restore the missing key"));
        let current = resolver::bootstrap(&config).unwrap();
        let next = MasterKey::from_bytes([42; 32]);
        resolver::stage_next(&config, &MasterKey::from_bytes([41; 32])).unwrap();
        resolver::stage_next(&config, &next).unwrap();
        assert_eq!(
            id(store.as_ref(), &fixture.dir, KeySlot::Current),
            Some(current.key_id())
        );
        assert_eq!(
            id(store.as_ref(), &fixture.dir, KeySlot::Next),
            Some(next.key_id())
        );
        assert_eq!(
            resolver::resolve_for_db(&config, next.key_id())
                .unwrap()
                .key_id(),
            next.key_id()
        );
        resolver::heal_pending_rotation(&config, next.key_id()).unwrap();
        assert_eq!(
            id(store.as_ref(), &fixture.dir, KeySlot::Current),
            Some(next.key_id())
        );
        assert_eq!(id(store.as_ref(), &fixture.dir, KeySlot::Next), None);
        for slot in [KeySlot::Current, KeySlot::Next] {
            store.clear_slot(&fixture.dir, slot).unwrap();
            store.clear_slot(&fixture.dir, slot).unwrap();
            assert_eq!(id(store.as_ref(), &fixture.dir, slot), None);
        }
        fixture.cleanup().unwrap();
        // No macOS locked-keychain case: reading a locked keychain makes `security` wait
        // on the system's unlock prompt, which a headless runner can never answer.
    }

    #[cfg(target_os = "linux")]
    pub fn locked_refusal() {
        require_enabled();
        // Prove the service is reachable before locking the disposable collection,
        // so an unavailable service cannot be mistaken for a locked-store refusal.
        let mut fixture = Fixture::new();
        let backend = fixture.source.backend();
        backend.load_slot(&fixture.dir, KeySlot::Current).unwrap();
        fixture.cleanup().unwrap();
        assert_eq!(
            std::env::var("CK_NATIVE_STORE_DISPOSABLE_SESSION").as_deref(),
            Ok("1"),
            "lock test requires CK_NATIVE_STORE_DISPOSABLE_SESSION=1 on an isolated bus/keyring"
        );
        // No items were created. After locking, cleanup must not access the collection.
        fixture.clean_store = false;
        let connection = zbus::blocking::Connection::session().unwrap();
        let service = zbus::blocking::Proxy::new(
            &connection,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
        )
        .unwrap();
        let collection: zbus::zvariant::OwnedObjectPath =
            service.call("ReadAlias", &("default",)).unwrap();
        let (_, prompt): (
            Vec<zbus::zvariant::OwnedObjectPath>,
            zbus::zvariant::OwnedObjectPath,
        ) = service.call("Lock", &(vec![&collection],)).unwrap();
        assert_eq!(prompt.as_str(), "/", "locking must not require a prompt");
        // Right after locking, the keyring service has answered that there is no default
        // collection. That is another refusal than the one tested here.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let default: zbus::zvariant::OwnedObjectPath =
                service.call("ReadAlias", &("default",)).unwrap();
            if default == collection {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the locked collection is no longer the default one: {default:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let start = std::time::Instant::now();
        for result in [
            backend
                .load_slot(&fixture.dir, KeySlot::Current)
                .map(|_| ()),
            backend.store_slot(&fixture.dir, KeySlot::Next, &MasterKey::from_bytes([7; 32])),
            backend.clear_slot(&fixture.dir, KeySlot::Current),
        ] {
            let error = result.unwrap_err();
            assert!(error.is_vault_locked());
            let message = error.to_string();
            assert!(
                message.contains("locked") && message.contains("ck auth bootstrap"),
                "{message}"
            );
            assert!(
                message.contains("sign in at this computer's desktop"),
                "{message}"
            );
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "a locked collection must refuse without waiting on a prompt"
        );
    }
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[ignore = "requires CK_NATIVE_STORE_TESTS=1 and an available native custody service"]
fn native_store_round_trip_both_slots_and_rotation() {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    native::round_trip();
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires CK_NATIVE_STORE_TESTS=1 and CK_NATIVE_STORE_DISPOSABLE_SESSION=1 on an isolated bus/keyring"]
fn secret_service_locked_collection_refuses_without_prompt() {
    #[cfg(target_os = "linux")]
    native::locked_refusal();
}
