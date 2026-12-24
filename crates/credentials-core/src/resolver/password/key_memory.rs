//! Memory outside this process that keeps an unlocked vault's wrapping key until the
//! computer restarts, so an update of the vault doesn't ask for the password again. On
//! Linux it is the kernel's key memory; the key is never written to a disk.

use super::WrappingKey;
#[cfg(any(target_os = "linux", test, feature = "test-support"))]
use super::WRAPPING_KEY_BYTES;
use crate::resolver::MasterKeyError;
#[cfg(any(target_os = "linux", test, feature = "test-support"))]
use zeroize::Zeroizing;

pub(super) trait KeyMemory: Send + Sync {
    /// The key kept under this name, or `None` when there is none (any more).
    fn get(&self, name: &str) -> Result<Option<WrappingKey>, MasterKeyError>;
    /// Keep a key under this name, replacing an earlier one.
    fn put(&self, name: &str, key: &WrappingKey) -> Result<(), MasterKeyError>;
    /// Remove the key under this name; a missing key is a success.
    fn forget(&self, name: &str) -> Result<(), MasterKeyError>;
}

/// Accept only a value of the right length. Any other value can't be a wrapping key, and
/// counts as none, so the next unlock replaces it.
#[cfg(any(target_os = "linux", test, feature = "test-support"))]
fn wrapping_key(bytes: &[u8]) -> Option<WrappingKey> {
    let mut key = Zeroizing::new([0; WRAPPING_KEY_BYTES]);
    if bytes.len() != key.len() {
        return None;
    }
    key.copy_from_slice(bytes);
    Some(WrappingKey::new(*key))
}

/// The key memory of this computer. Builds with test support never reach the kernel's by
/// default: they use a stand-in, so a test can't touch a real vault's key.
pub(super) fn system() -> Box<dyn KeyMemory> {
    #[cfg(any(test, feature = "test-support"))]
    return stand_in::chosen();
    #[cfg(not(any(test, feature = "test-support")))]
    real()
}

#[cfg(target_os = "linux")]
fn real() -> Box<dyn KeyMemory> {
    Box::new(KernelKeyMemory)
}

#[cfg(not(target_os = "linux"))]
fn real() -> Box<dyn KeyMemory> {
    Box::new(NoKeyMemory)
}

#[cfg(not(target_os = "linux"))]
struct NoKeyMemory;

#[cfg(not(target_os = "linux"))]
impl KeyMemory for NoKeyMemory {
    fn get(&self, _: &str) -> Result<Option<WrappingKey>, MasterKeyError> {
        Err(unavailable("only Linux has it"))
    }
    fn put(&self, _: &str, _: &WrappingKey) -> Result<(), MasterKeyError> {
        Err(unavailable("only Linux has it"))
    }
    fn forget(&self, _: &str) -> Result<(), MasterKeyError> {
        Err(unavailable("only Linux has it"))
    }
}

fn unavailable(reason: impl std::fmt::Display) -> MasterKeyError {
    MasterKeyError::KeyMemoryUnavailable(reason.to_string())
}

/// The account's user keyring in the Linux kernel. A systemd user service and an SSH login
/// have different session keyrings, so the key goes into the keyring that all processes of
/// the account share.
#[cfg(target_os = "linux")]
pub(super) struct KernelKeyMemory;

#[cfg(target_os = "linux")]
mod kernel {
    use super::*;
    use linux_keyutils::{KeyError, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission};

    /// These mean that there is no usable key, not that the kernel refused the call.
    fn is_absent(error: KeyError) -> bool {
        matches!(
            error,
            KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked
        )
    }

    fn user_keyring() -> Result<KeyRing, MasterKeyError> {
        KeyRing::from_special_id(KeyRingIdentifier::User, true).map_err(unavailable)
    }

    impl KeyMemory for KernelKeyMemory {
        fn get(&self, name: &str) -> Result<Option<WrappingKey>, MasterKeyError> {
            let key = match user_keyring()?.search(name) {
                Ok(key) => key,
                Err(e) if is_absent(e) => return Ok(None),
                Err(e) => return Err(unavailable(e)),
            };
            // One byte more than a key, so a longer value is noticed.
            let mut bytes = Zeroizing::new([0u8; WRAPPING_KEY_BYTES + 1]);
            match key.read(&mut *bytes) {
                Ok(len) => Ok(bytes.get(..len).and_then(wrapping_key)),
                Err(e) if is_absent(e) => Ok(None),
                Err(e) => Err(unavailable(e)),
            }
        }

        fn put(&self, name: &str, key: &WrappingKey) -> Result<(), MasterKeyError> {
            // Only a process that has the user keyring among its own keyrings may set a
            // new key's permission. A login session isn't always linked to it, so link it
            // to this thread, which leaves nothing behind when the thread ends.
            KeyRing::from_special_id(KeyRingIdentifier::Thread, true)
                .and_then(|thread| thread.link_keyring_id(KeyRingIdentifier::User))
                .map_err(unavailable)?;
            let stored = user_keyring()?
                .add_key(name, key.expose())
                .map_err(unavailable)?;
            // The default lets only sessions linked to the user keyring read the key. The
            // vault's service and an SSH login are separate sessions of one account, so
            // let the account itself find and read it, and no other account.
            stored
                .set_perms(
                    KeyPermissionsBuilder::builder()
                        .posessor(Permission::ALL)
                        .user(Permission::VIEW | Permission::READ | Permission::SEARCH)
                        .build(),
                )
                .map_err(unavailable)
        }

        fn forget(&self, name: &str) -> Result<(), MasterKeyError> {
            let ring = user_keyring()?;
            match ring.search(name).and_then(|key| ring.unlink_key(key)) {
                Ok(()) => Ok(()),
                Err(e) if is_absent(e) => Ok(()),
                Err(e) => Err(unavailable(e)),
            }
        }
    }
}

/// Stand-ins for tests, compiled only with test support. `CK_TEST_KEY_MEMORY` names a
/// folder that several test processes share as their key memory, or is `kernel` for the
/// real one. Without it the stand-in lives in this process only.
#[cfg(any(test, feature = "test-support"))]
mod stand_in {
    use super::*;
    use std::{
        collections::HashMap,
        path::PathBuf,
        sync::{LazyLock, Mutex},
    };

    pub(super) fn chosen() -> Box<dyn KeyMemory> {
        match std::env::var_os("CK_TEST_KEY_MEMORY") {
            Some(value) if value == "kernel" => real(),
            Some(folder) => Box::new(Folder(folder.into())),
            None => Box::new(InProcess),
        }
    }

    static KEPT: LazyLock<Mutex<HashMap<String, WrappingKey>>> = LazyLock::new(Mutex::default);

    /// Names contain the vault's own service name, so parallel tests don't meet here.
    struct InProcess;

    impl KeyMemory for InProcess {
        fn get(&self, name: &str) -> Result<Option<WrappingKey>, MasterKeyError> {
            Ok(KEPT.lock().unwrap().get(name).cloned())
        }
        fn put(&self, name: &str, key: &WrappingKey) -> Result<(), MasterKeyError> {
            KEPT.lock().unwrap().insert(name.into(), key.clone());
            Ok(())
        }
        fn forget(&self, name: &str) -> Result<(), MasterKeyError> {
            KEPT.lock().unwrap().remove(name);
            Ok(())
        }
    }

    struct Folder(PathBuf);

    impl Folder {
        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name.replace(':', "_"))
        }
    }

    impl KeyMemory for Folder {
        fn get(&self, name: &str) -> Result<Option<WrappingKey>, MasterKeyError> {
            match std::fs::read(self.file(name)) {
                Ok(bytes) => Ok(wrapping_key(&bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(unavailable(e)),
            }
        }
        fn put(&self, name: &str, key: &WrappingKey) -> Result<(), MasterKeyError> {
            let temp = self.file(name).with_extension("tmp");
            std::fs::write(&temp, key.expose())
                .and_then(|()| std::fs::rename(&temp, self.file(name)))
                .map_err(unavailable)
        }
        fn forget(&self, name: &str) -> Result<(), MasterKeyError> {
            match std::fs::remove_file(self.file(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(unavailable(e)),
                _ => Ok(()),
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn the_real_kernel_key_memory_keeps_replaces_and_forgets_a_key() {
        let memory = KernelKeyMemory;
        let name = format!("cortexkit:claustrum:test:{}", std::process::id());
        let first = WrappingKey::new([1; WRAPPING_KEY_BYTES]);
        if let Err(refused) = memory.put(&name, &first) {
            println!("skipped: this computer's kernel refuses the key memory: {refused}");
            return;
        }
        // Another thread has no keyring of its own that leads to the key, so it reads it
        // through the account's permission alone, as the vault's service does.
        let read = |name: String| {
            std::thread::spawn(move || KernelKeyMemory.get(&name).unwrap())
                .join()
                .unwrap()
        };
        assert_eq!(read(name.clone()), Some(first));
        let second = WrappingKey::new([2; WRAPPING_KEY_BYTES]);
        memory.put(&name, &second).unwrap();
        assert_eq!(read(name.clone()), Some(second));
        assert_eq!(memory.get(&format!("{name}:other")).unwrap(), None);
        memory.forget(&name).unwrap();
        assert_eq!(memory.get(&name).unwrap(), None);
        memory.forget(&name).unwrap();
    }
}
