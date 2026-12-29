//! Master-key storage in Windows Credential Manager, the Linux Secret Service and
//! systemd's encrypted credentials.
//! Items are named exactly as the macOS keychain names them: a service string derived
//! from the vault's data directory, and one account per key slot (current and next).
//! Secret Service is called through its raw D-Bus methods, so a reply asking for an
//! interactive prompt is refused, never shown or waited on.

#[cfg(any(windows, target_os = "linux", test))]
use super::KeychainCli;
#[cfg(not(target_os = "linux"))]
use super::MadeFor;
use super::{KeySlot, MasterKeyError, MasterKeyStore, SlotNames};
use crate::key::MasterKey;
use std::path::Path;

/// Windows per-user generic credentials, protected at rest by DPAPI.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct CredentialManager(SlotNames);
/// Linux's default Secret Service collection on the user's session bus.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct SecretService(SlotNames);

impl CredentialManager {
    pub(super) fn named(names: SlotNames) -> Self {
        Self(names)
    }
}

impl SecretService {
    pub(super) fn named(names: SlotNames) -> Self {
        Self(names)
    }
}

fn unavailable(backend: &'static str, reason: impl ToString) -> MasterKeyError {
    MasterKeyError::NativeStoreUnavailable {
        backend,
        reason: reason.to_string(),
    }
}

// Both native stores write through this function, so a write during rotation names
// the same service and slot account that load and delete use. The service comes from
// the keychain's derivation, unchanged: that string is how existing macOS vaults find
// their keys, so it must never change.
#[cfg(any(windows, target_os = "linux", test))]
fn write_slot(
    names: &SlotNames,
    data_dir: &Path,
    slot: KeySlot,
    key: &MasterKey,
    write: impl FnOnce(&str, &str, &str) -> Result<(), MasterKeyError>,
) -> Result<(), MasterKeyError> {
    let service = names.service(data_dir)?;
    let account = KeychainCli::account_for(slot);
    let encoded = super::encode_hex_key(key);
    write(&service, &account, &encoded)
}

/// Secret Service answers `/` when an operation completed and a prompt path when it
/// needs one. A prompt path is refused, never executed: the vault runs unattended.
#[cfg(any(target_os = "linux", test))]
fn refuse_prompt_path(path: &str) -> Result<(), MasterKeyError> {
    if path == "/" {
        Ok(())
    } else {
        Err(unavailable(
            "secret-service",
            "operation requires an interactive prompt; unattended access refused",
        ))
    }
}

#[cfg(any(windows, target_os = "linux", test))]
fn decode_secret(raw: &[u8]) -> Result<MasterKey, MasterKeyError> {
    let bytes = super::decode_hex_key(raw)?;
    Ok(MasterKey::from_bytes(*bytes))
}

#[cfg(any(windows, test))]
fn windows_target(service: &str, account: &str) -> String {
    format!("{service}/{account}")
}

#[cfg(windows)]
mod windows {
    use super::*;
    use zeroize::Zeroizing;

    fn entry(service: &str, account: &str) -> Result<keyring::Entry, MasterKeyError> {
        // Explicit target keeps the two slot accounts distinct in the flat Windows store.
        keyring::Entry::new_with_target(&windows_target(service, account), service, account)
            .map_err(|e| unavailable("credential-manager", e))
    }

    impl MasterKeyStore for CredentialManager {
        fn load_slot(
            &self,
            dir: &Path,
            slot: KeySlot,
        ) -> Result<Option<MasterKey>, MasterKeyError> {
            let service = self.0.service(dir)?;
            match entry(&service, &KeychainCli::account_for(slot))?.get_password() {
                Ok(value) => decode_secret(Zeroizing::new(value).as_bytes()).map(Some),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(unavailable("credential-manager", e)),
            }
        }

        fn store_slot(
            &self,
            dir: &Path,
            slot: KeySlot,
            key: &MasterKey,
        ) -> Result<(), MasterKeyError> {
            write_slot(&self.0, dir, slot, key, |service, account, encoded| {
                entry(service, account)?
                    .set_password(encoded)
                    .map_err(|e| unavailable("credential-manager", e))
            })
        }

        fn clear_slot(&self, dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
            let service = self.0.service(dir)?;
            match entry(&service, &KeychainCli::account_for(slot))?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(unavailable("credential-manager", e)),
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) mod linux;
#[cfg(target_os = "linux")]
mod system_credential;
#[cfg(target_os = "linux")]
pub use system_credential::SystemCredential;

#[cfg(target_os = "linux")]
pub(super) use system_credential::made_for as system_credential_made_for;

#[cfg(not(target_os = "linux"))]
pub(super) fn system_credential_made_for(_: &Path, _: &SlotNames) -> MadeFor {
    MadeFor::Unknown
}

/// A key file encrypted by systemd. Only a Linux build can use it.
#[cfg(not(target_os = "linux"))]
#[derive(Default)]
pub struct SystemCredential(());

#[cfg(not(target_os = "linux"))]
impl SystemCredential {
    pub(super) fn named(_: SlotNames) -> Self {
        Self::default()
    }
}

macro_rules! unsupported_store {
    ($store:ty, $backend:literal) => {
        impl MasterKeyStore for $store {
            fn load_slot(&self, _: &Path, _: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
                Err(unavailable($backend, "this build is running on another OS"))
            }
            fn store_slot(
                &self,
                _: &Path,
                _: KeySlot,
                _: &MasterKey,
            ) -> Result<(), MasterKeyError> {
                Err(unavailable($backend, "this build is running on another OS"))
            }
            fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
                Err(unavailable($backend, "this build is running on another OS"))
            }
        }
    };
}
#[cfg(not(windows))]
unsupported_store!(CredentialManager, "credential-manager");
#[cfg(not(target_os = "linux"))]
unsupported_store!(SecretService, "secret-service");
#[cfg(not(target_os = "linux"))]
unsupported_store!(SystemCredential, "system-credential");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;
    use std::collections::HashMap;

    #[test]
    fn scoped_service_and_windows_target_stay_in_the_native_name_bounds() {
        use crate::resolver::{encode_key_source_v2, Custody, KeyScope, KeySource};
        let dir = TestTempDir::new(format!("native-scoped-{}", std::process::id()));
        let legacy = crate::contract::keychain_service_for(&dir).unwrap();
        let scope = KeyScope::from_bytes([0xab; 16]);
        let expected = format!("{legacy}-{}", "ab".repeat(16));
        assert!(expected.starts_with("cortexkit-credentials:"));
        assert_eq!(expected.len(), 71);
        for source in [KeySource::Keychain, KeySource::CredentialManager] {
            std::fs::write(
                dir.join("key-source"),
                encode_key_source_v2(scope, Some(&source)).unwrap(),
            )
            .unwrap();
            let names = Custody::read(&dir, &dir).names();
            let service = names.service(&dir).unwrap();
            assert_eq!(service, expected);
            let current = KeychainCli::account_for(KeySlot::Current);
            let next = KeychainCli::account_for(KeySlot::Next);
            assert_eq!(
                windows_target(&service, &current),
                format!("{expected}/master-key")
            );
            let target = windows_target(&service, &next);
            assert_eq!(target, format!("{expected}/master-key-next"));
            assert_eq!(target.len(), 87);
            let alias = dir.join(".");
            let alias_names = Custody::read(&alias, &dir).names();
            assert_eq!(alias_names.service(&alias).unwrap(), service);
        }
    }

    #[test]
    fn native_write_preserves_both_slot_identities() {
        let dir = TestTempDir::new(format!("native-slot-{}", std::process::id()));
        let current = MasterKey::from_bytes([11; 32]);
        let next = MasterKey::from_bytes([22; 32]);
        let mut items = HashMap::new();
        for (slot, key) in [(KeySlot::Current, &current), (KeySlot::Next, &next)] {
            write_slot(
                &SlotNames::default(),
                &dir,
                slot,
                key,
                |service, account, value| {
                    assert_eq!(
                        Some(service.to_owned()),
                        crate::contract::keychain_service_for(&dir)
                    );
                    items.insert(
                        account.to_owned(),
                        decode_secret(value.as_bytes())?.key_id(),
                    );
                    Ok(())
                },
            )
            .unwrap();
        }
        let account = crate::contract::KEYCHAIN_ACCOUNT_CURRENT;
        assert_eq!(items.len(), 2);
        assert_eq!(items.get(account), Some(&current.key_id()));
        assert_eq!(items.get(&format!("{account}-next")), Some(&next.key_id()));
    }

    #[test]
    fn secret_service_prompt_handle_is_refused() {
        assert!(refuse_prompt_path("/").is_ok());
        let error = refuse_prompt_path("/org/freedesktop/secrets/prompt/1").unwrap_err();
        assert!(error.to_string().contains("ck auth bootstrap"));
        assert!(error.to_string().contains("interactive prompt"));
    }

    #[test]
    fn native_refusals_name_store_and_remedies() {
        let missing = MasterKeyError::NotBootstrapped.to_string();
        assert!(
            missing.contains("ck auth bootstrap") && missing.contains("restore the missing key")
        );
        let error = unavailable("credential-manager", "access refused");
        assert!(error.is_vault_locked());
        let message = error.to_string();
        for expected in [
            "credential-manager",
            "--key-path",
            "CK_MASTER_KEY_PATH",
            "cannot be redirected",
            "access refused",
            "sign in as the vault owner",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        // On a server nobody can open a keyring, so the messages name what helps there,
        // and never the key file: that one is for people who know why they want it.
        for (backend, remedy) in [
            ("secret-service", "`ck auth bootstrap` finds a way"),
            (
                "system-credential",
                "`ck auth recover --data-dir <vault folder>`",
            ),
        ] {
            let error = unavailable(backend, "access refused");
            assert!(error.is_vault_locked());
            let message = error.to_string();
            for expected in [backend, "access refused", remedy] {
                assert!(message.contains(expected), "{message}");
            }
            assert!(!message.contains("--key-path"), "{message}");
        }
    }
}
