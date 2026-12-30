//! Master-key resolution: where the vault's 32-byte master key comes from, and
//! the fail-closed rules around it.
//!
//! ## Pluggable backends
//!
//! Custody is a pluggable [`MasterKeyStore`] backend trait so new mechanisms slot
//! in without restructuring the resolver. Native stores are the default on each OS:
//! - [`KeychainCli`] (desktop): a macOS Keychain generic password, addressed by a
//!   fixed service/account read via the `security` CLI. A locked keychain fails
//!   closed as `vault_locked` rather than blocking on an interactive unlock prompt.
//! - [`CredentialManager`] (Windows): a per-user DPAPI-protected generic credential.
//! - [`SecretService`] (Linux): the unlocked default collection on the session bus.
//!   No backend requests an interactive unlock or executes a Secret Service prompt.
//! - [`SystemCredential`] (Linux server): a file beside the vault that systemd encrypted
//!   for this computer and account.
//! - [`PasswordStore`] (Linux server without a desktop): the key sealed in a file beside
//!   the vault's folder, under a password entered once after each restart.
//! - [`OperatorPathStore`] (headless/server): an operator-provisioned key file that
//!   MUST live OUTSIDE the vault data tree. Co-locating the key beside `store.db` is
//!   forbidden — a single backup that captured both the ciphertext and its key would
//!   defeat at-rest encryption entirely — so resolution fails closed if the key file
//!   resolves to a directory under the data dir.
//!
//! Future backends (such as signed-app key delivery)
//! implement the same trait and add a [`KeySource`] variant; the orchestration below
//! is backend-agnostic, so they need no resolver changes.
//!
//! First-run [`bootstrap`] mints a CSPRNG key into the active backend, failing
//! closed if the store is not writable. The vault directory is created `0700`.
//!
//! ## Wrong-key fast-fail (above the backend)
//!
//! [`resolve`] takes an optional expected [`KeyId`] (the fingerprint the vault
//! recorded for the key its records are sealed under). If the loaded key's
//! fingerprint does not match, resolution fails with [`MasterKeyError::KeyMismatch`]
//! BEFORE any record is decrypted — so supplying the wrong or a rotated key is a
//! single clean `vault_locked`, not a flood of per-record decrypt failures. This
//! check lives in the resolver, ABOVE the backend, so it applies uniformly to every
//! backend.
//!
//! ## Testability
//!
//! The impure keychain command execution is kept thin and separated from a PURE
//! classifier ([`classify_keychain_find`]) that maps a `security` invocation's
//! exit/output to an outcome, so the locked/not-found/found decision is unit-
//! tested without macOS. The operator-path logic is plain filesystem work and is
//! tested directly.

use std::path::{Path, PathBuf};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::key::{KeyId, MasterKey, MASTER_KEY_LEN};

mod aside;
mod choice;
mod closed;
mod copied;
mod custody;
#[cfg(unix)]
// Stores for Linux keep their files in this folder. Other Unix builds compile only some.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod key_folder;
#[cfg(test)]
mod memory_stores;
mod native;
mod operation;
mod password;
mod recovery_custody;
mod setup;
mod source_record;
pub use aside::aside_folder;
pub use choice::{
    choose_key_source, key_status, look_at_recovery_custody, preflight_recovery_custody,
    try_key_file, KeyChoice, RefusedSource,
};
pub use closed::{
    look_before_start, store_in_use, vault_has_recovery_key, ClosedState, ClosedVault, StartLook,
};
pub use copied::{check_copied_vault, CopiedVault, CopiedVaultError};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use custody::prepare_separate_vault;
pub(crate) use custody::require_legacy_recovery_source;
pub use custody::{
    encode_key_source_v2, read_custody, read_custody_for_diagnostics, require_unscoped_custody,
    Custody, CustodyOperation, CustodyRead, CustodyState, KeyNameRecord, KeyNameState,
    KeyNameUnsafe, KeyScope, MachineId, SourceObject, SourceOnlyCustody,
};
pub use native::{CredentialManager, SecretService, SystemCredential};
pub(crate) use password::install_recovered;
pub use password::{MoveOutcome, NewPassword, PasswordStore, VaultPassword, MIN_PASSWORD_CHARS};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub(crate) use recovery_custody::select_scoped_recovery_from;
pub(crate) use recovery_custody::{scoped_recovery_store_state, select_scoped_recovery};
pub use setup::{ScopedSetup, ScopedSetupLease, SetupOutcome};
pub use source_record::{
    key_source, key_source_for_open_store, key_source_with_overrides, key_source_without_store,
    parse_key_source_record, read_key_source,
};
pub use source_record::{read_store_key_state, StoreKeyState};

/// How the master key is stored for this vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// macOS Keychain generic password (the desktop default). Fieldless on purpose:
    /// the keychain item's service is DERIVED from the vault's canonical data
    /// directory at each op ([`contract::keychain_service_for`]), and the account
    /// from the slot scheme — so there is no service/account string stored here for
    /// the CLI and daemon to set differently and drift apart. Two vaults on one
    /// machine get distinct keychain items because their data directories differ.
    Keychain,
    /// Windows Credential Manager, scoped by the same per-vault service and slots.
    CredentialManager,
    /// Linux Secret Service, in an already-unlocked default collection.
    SecretService,
    /// A key file that systemd encrypted for this computer and account (Linux, systemd
    /// 256 or newer). It lies beside the vault's folder, never in it.
    SystemCredential,
    /// A file beside the vault's folder, sealed with a password that a person enters once
    /// after each restart of the computer. Linux only.
    Password,
    /// An explicitly selected operator key file (headless/server). Must live OUTSIDE
    /// the vault data tree (enforced at resolve/bootstrap time).
    OperatorPath {
        /// Absolute path to the key file (64 hex chars = 32 bytes).
        path: PathBuf,
    },
}

/// Inputs that locate the vault's key and data directory.
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    /// The vault data directory (holds `store.db`), also the root the operator key
    /// path must NOT live under.
    pub data_dir: PathBuf,
    /// Where the master key lives.
    pub source: KeySource,
}

/// Whether a key file was made for the folder that the vault is in now. A key that the
/// system or a password seals opens only while the vault's folder has the real path that it
/// had when the key was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MadeFor {
    Here,
    /// The vault's folder had this path then.
    Elsewhere(PathBuf),
    /// Nobody wrote it down: there is no such file, or an earlier version made it.
    Unknown,
}

/// What a person whose vault has moved needs to know. Without `from`, for a report that a
/// person may send away, it leaves out the path.
fn moved_sentence(from: Option<&Path>, has_recovery_key: bool) -> String {
    let (was, there) = match from {
        Some(from) => (format!(": it was at {}", from.display()), "there"),
        None => (String::new(), "at its old path"),
    };
    let recover = if has_recovery_key {
        ", or use your recovery key: ck auth recover"
    } else {
        ""
    };
    format!(
        "CortexKit's folder has moved{was}. The key opens only {there}. Give the folder its old \
         path back (a mount, not a link){recover}."
    )
}

/// A master-key resolution failure. Every variant is fail-closed and typed — the
/// resolver never panics and never surfaces key bytes.
#[derive(Debug)]
pub enum MasterKeyError {
    /// The key store is present but locked / unavailable without interaction
    /// (keychain locked, pre-login). Maps to the wire `vault_locked`.
    VaultLocked,
    /// The key is sealed with a password that nobody has entered since the computer
    /// started. Only the `password` source has this state, and only a person ends it.
    /// Maps to the wire `vault_locked`.
    PasswordNeeded,
    /// The entered password doesn't open the sealed master key. Nothing was changed. After
    /// a move of the vault's folder no password opens it, so this says where it belongs.
    WrongPassword(MadeFor),
    /// A new password is shorter than [`MIN_PASSWORD_CHARS`].
    PasswordTooShort,
    /// The kernel's key memory refuses to keep or return the wrapping key.
    KeyMemoryUnavailable(String),
    /// No key has been provisioned yet (first run): caller may [`bootstrap`].
    NotBootstrapped,
    /// The source was recorded, but the initial bootstrap did not leave a readable key
    /// and the database has not held vault data.
    SetupIncomplete { keychain: bool },
    /// The loaded key's fingerprint does not match the vault's recorded key_id —
    /// the wrong or a rotated key. Maps to the wire `vault_locked`.
    KeyMismatch { loaded: KeyId, expected: KeyId },
    /// NEITHER key slot holds the key the database is sealed under.
    ///
    /// Distinct from [`MasterKeyError::KeyMismatch`], which reports one loaded key
    /// disagreeing with an expectation. Here every slot was searched and none matched,
    /// so there is no "loaded" key to name — only the fingerprint the database needs.
    /// Reported separately because the operator actions differ: a mismatch means the
    /// wrong key was supplied, while this means the right key is absent from the store
    /// (restore it from backup, or recover the vault). Maps to the wire `vault_locked`.
    NoSlotMatchesDb { expected: KeyId },
    /// EVERY key slot came back empty, so no key was even visible to compare.
    ///
    /// Split from [`MasterKeyError::NoSlotMatchesDb`] because the likely cause differs.
    /// With the macOS keychain backend (`keychain: true`), a `ck auth` run from a shell
    /// outside the owner's login session (plain `sudo -u`, a VM tool's exec) gets "not
    /// found" from the login keychain even though the key is there and the daemon reads
    /// it fine. Reporting that as "no slot holds the key" sent an operator looking for a
    /// wrong or lost key. With a key file it means the file is absent. Maps to the wire
    /// `vault_locked`, like its sibling.
    NoKeyVisible { expected: KeyId, keychain: bool },
    /// The operator key path resolves to a directory under the data tree, which
    /// is forbidden (a single backup would leak both ciphertext and key).
    KeyPathUnderDataDir { key_dir: PathBuf, data_dir: PathBuf },
    /// The operator key path is structurally unusable (no parent, parent dir
    /// absent). The operator must provision the directory out-of-band.
    KeyPathInvalid(String),
    /// A key file is not regular, has an untrusted owner, or permits other users access.
    KeyPathUnsafe(String),
    /// The recorded backend or format is not supported by this build.
    KeySourceInvalid(String),
    /// The vault's database could not be inspected because SQLite reported damage.
    StoreDamaged(String),
    /// A file override disagrees with the recorded backend or master-key file path.
    KeySourceConflict { recorded: String, requested: String },
    /// Bootstrap could not write the new key to the chosen store.
    KeyStoreUnwritable(String),
    /// The vault's records are sealed under a key that this computer doesn't have, for
    /// example because its folder came back from a backup. A new key can't open it.
    StoreAlreadySealed(PathBuf),
    /// Stored key material is not a valid 32-byte hex key.
    InvalidKeyMaterial(String),
    /// Bootstrap was attempted but a master key is ALREADY provisioned in this
    /// backend. Bootstrap is strictly first-run; refusing to clobber an existing
    /// key is what stops a stray second bootstrap from replacing the key every
    /// existing record is sealed under (which would brick the whole vault). Both
    /// v1 backends raise this symmetrically.
    KeyAlreadyProvisioned(String),
    /// Running the keychain CLI failed (spawn error, non-macOS host, ...).
    KeychainExec(String),
    /// The platform has no macOS keychain at all -- the `security` binary is absent.
    ///
    /// SEPARATE FROM `KeychainExec` ON PURPOSE. Collapsed together, a Linux operator
    /// who omits `--key-path` is told "keychain command failed: No such file or
    /// directory", which names a keychain problem and a missing file, and neither is
    /// the remedy. Reported from a real Linux deployment 2026-08-17 (issue #3): the
    /// message sends the reader looking for a keychain they can never have.
    KeychainUnavailable,
    /// The native store is absent, locked, or refuses key access without user
    /// interaction. A refusal cannot authorize switching to another custody backend.
    NativeStoreUnavailable {
        backend: &'static str,
        reason: String,
    },
    /// A filesystem error preparing the vault dir or reading/writing the key.
    Io(std::io::Error),
    /// The OS CSPRNG failed during bootstrap.
    Csprng,
}

impl MasterKeyError {
    /// Whether this failure should surface to consumers as `vault_locked` (a
    /// clean back-off signal) rather than a hard error. A locked store and a
    /// wrong/rotated key are both "the vault cannot be opened right now."
    pub fn is_vault_locked(&self) -> bool {
        matches!(
            self,
            MasterKeyError::VaultLocked
                | MasterKeyError::PasswordNeeded
                | MasterKeyError::NativeStoreUnavailable { .. }
                | MasterKeyError::KeyMismatch { .. }
                | MasterKeyError::NoSlotMatchesDb { .. }
                | MasterKeyError::NoKeyVisible { .. }
        )
    }
}

/// What a person has to do when the vault waits for its password. The vault's health and
/// the commands use the same words.
pub const LOCKED_SENTENCE: &str = "Locked. Enter the vault's password with `ck auth unlock`.";

impl std::fmt::Display for MasterKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // NAMES THE REMEDY UNCONDITIONALLY, unlike `KeyStoreUnwritable` below, and
            // the difference is the variant's origin rather than a judgement call.
            // `VaultLocked` has exactly ONE construction site -- `KeychainFind::Locked`,
            // which is `security` exiting 36 (`errSecInteractionNotAllowed & 0xFF`) or
            // saying so in stderr. So every instance IS a locked login keychain, and the
            // unlock advice can never be the wrong advice here. `KeyStoreUnwritable`
            // covers permissions and disk failures too, which is why that one has to
            // inspect the platform message before suggesting anything.
            //
            // WITHOUT THIS THE OPERATOR GOT A DIAGNOSIS AND NO NEXT STEP. Measured by
            // SUBC on a macOS VM over SSH, 2026-09-11: the classification fix landed and
            // the refusal read `vault is locked (key store unavailable)` -- typed,
            // readable, and silent about the one command that clears it. The earlier
            // remedy work sat on the WRITE path (bootstrap), so a read that could not
            // resolve the key never reached it.
            MasterKeyError::VaultLocked => f.write_str(
                "vault is locked (key store unavailable)\n  the login keychain is locked \
                 (typical over SSH or on a headless session); unlock it with \
                 `security unlock-keychain ~/Library/Keychains/login.keychain-db` and \
                 retry; --key-path / CK_MASTER_KEY_PATH can select an operator key file \
                 for a new vault, but cannot redirect a recorded keychain vault",
            ),
            MasterKeyError::PasswordNeeded => f.write_str(LOCKED_SENTENCE),
            MasterKeyError::WrongPassword(MadeFor::Here) => {
                f.write_str("the password is wrong; nothing was changed")
            }
            MasterKeyError::WrongPassword(MadeFor::Elsewhere(from)) => write!(
                f,
                "the key didn't open; nothing was changed. {}",
                moved_sentence(Some(from), true)
            ),
            MasterKeyError::WrongPassword(MadeFor::Unknown) => f.write_str(
                "the password is wrong; nothing was changed\n  if CortexKit's folder has moved \
                 since you set the password, the key opens only at the folder's old path: give the \
                 folder that path back (a mount, not a link)",
            ),
            MasterKeyError::PasswordTooShort => write!(
                f,
                "the password is too short; use at least {MIN_PASSWORD_CHARS} characters"
            ),
            MasterKeyError::KeyMemoryUnavailable(m) => write!(
                f,
                "the Linux kernel's key memory isn't available to this account ({m}); the \
                 vault needs it to stay open with a password"
            ),
            MasterKeyError::NotBootstrapped => f.write_str(
                "no master key has been provisioned; run `ck auth bootstrap` for a new vault; \
                 for a recorded vault, restore the missing key in its recorded backend instead of bootstrapping",
            ),
            MasterKeyError::SetupIncomplete { keychain } => {
                let source = if *keychain { "the login keychain" } else { "its recorded key store" };
                write!(f, "the first vault setup did not finish: no master key is visible in {source}; \
                           this vault holds no credentials yet. Run `ck auth bootstrap` or retry `ck setup claustrum`")
            }
            MasterKeyError::KeyMismatch { loaded, expected } => write!(
                f,
                "loaded master key {} does not match the vault's key {}",
                loaded.to_hex(),
                expected.to_hex()
            ),
            MasterKeyError::NoSlotMatchesDb { expected } => write!(
                f,
                "no master key slot holds the key this vault is sealed under ({})",
                expected.to_hex()
            ),
            MasterKeyError::NoKeyVisible {
                expected,
                keychain: true,
            } => write!(
                f,
                "no master key is visible to this process (the vault is sealed under {})\n  \
                 every keychain slot came back empty; this is usually a shell outside \
                 the owner's login session (plain `sudo -u`, a VM tool's exec), which cannot \
                 see the login keychain; run it inside that session, for example \
                 `sudo launchctl asuser \"$(id -u <user>)\" sudo -u <user> ck auth ...`; \
                 if the key is missing, restore the original key to the keychain",
                expected.to_hex()
            ),
            MasterKeyError::NoKeyVisible {
                expected,
                keychain: false,
            } => write!(
                f,
                "no master key is visible to this process (the vault is sealed under {})\n  \
                 every key slot came back empty; check that the configured key source \
                 (its key file, or the OS credential store entry) is present and readable \
                 by this user; if the key is missing, restore the original key to its recorded backend",
                expected.to_hex()
            ),
            MasterKeyError::KeyPathUnderDataDir { key_dir, data_dir } => write!(
                f,
                "operator key directory {} is inside the vault data dir {} (forbidden co-location)",
                key_dir.display(),
                data_dir.display()
            ),
            MasterKeyError::KeyPathInvalid(m) => write!(f, "operator key path is unusable: {m}"),
            MasterKeyError::KeyPathUnsafe(m) => write!(f, "unsafe operator key file: {m}"),
            MasterKeyError::KeySourceInvalid(m) | MasterKeyError::StoreDamaged(m) => {
                write!(f, "invalid key-source: {m}")
            }
            MasterKeyError::KeySourceConflict { recorded, requested } => write!(
                f,
                "key-source records {recorded}, but the override requests {requested}; remove the conflicting --key-path / CK_MASTER_KEY_PATH override"
            ),
            MasterKeyError::KeyAlreadyProvisioned(m) => {
                write!(f, "a master key is already provisioned: {m}")
            }
            // NAMES THE REMEDY FOR THE ONE CAUSE AN OPERATOR CAN FIX, and only when the
            // platform message says so. On a headless or SSH macOS session the login
            // keychain is locked and Security returns "User interaction is not allowed",
            // which is recoverable in one command -- but the bare passthrough left the
            // operator holding a platform string with no next step. Measured on a fresh
            // macOS VM over SSH, 2026-09-03, where `ck setup claustrum` stopped here.
            //
            // Conditioned on the marker rather than appended always: suggesting an
            // unlock for a genuine permissions or disk failure sends the operator down a
            // path that cannot work, which is worse than saying nothing.
            MasterKeyError::KeyStoreUnwritable(m) => {
                if m.contains("User interaction is not allowed") {
                    write!(
                        f,
                        "key store is not writable: {m}\n  the login keychain is locked \
                         (typical over SSH or on a headless session); unlock it with \
                         `security unlock-keychain ~/Library/Keychains/login.keychain-db` \
                          and retry; --key-path / CK_MASTER_KEY_PATH can select an operator \
                          key file for a new vault, but cannot redirect a recorded keychain vault"
                    )
                } else {
                    write!(f, "key store is not writable: {m}")
                }
            }
            MasterKeyError::StoreAlreadySealed(data_dir) => write!(
                f,
                "this vault is already sealed under a key that isn't on this computer, so no \
                 new key was written\n  bring it back with its recovery key: \
                 ck auth recover --data-dir {}\n  or restore the original key to the place \
                 where this vault kept it",
                shell_quoted(data_dir)
            ),
            MasterKeyError::InvalidKeyMaterial(m) => {
                write!(f, "stored key material is invalid: {m}")
            }
            MasterKeyError::KeychainExec(m) => write!(f, "keychain command failed: {m}"),
            MasterKeyError::KeychainUnavailable => f.write_str(
                "this vault keeps its key in a macOS keychain, and this computer has none (the \
                 `security` command is not present); bring the vault back here with its \
                 recovery key: `ck auth recover --data-dir <vault folder>`; if its key is in a file instead, name that \
                 file with --key-path <file> or CK_MASTER_KEY_PATH=<file>",
            ),
            MasterKeyError::NativeStoreUnavailable {
                backend: "secret-service",
                reason,
            } => write!(
                f,
                "secret-service: this computer's keyring can't be used: {reason}\n  the keyring \
                 opens when you sign in at this computer's desktop; a login over SSH doesn't \
                 open it\n  a new vault on a server needs no keyring: `ck auth bootstrap` \
                 finds a way that works there\n  a vault that already keeps its key in the \
                 keyring opens again once you have signed in at the desktop",
            ),
            MasterKeyError::NativeStoreUnavailable {
                backend: "system-credential",
                reason,
            } => write!(
                f,
                "system-credential: the system can't encrypt or open the vault's key: {reason}\n  \
                 such a key opens only on the computer and under the account that made it, and \
                 while CortexKit's folder has the path it had then\n  an update of this \
                 computer's firmware or of Secure Boot can also keep it from opening\n  \
                 if the folder has moved, give it its old path back (a mount, not a link); \
                 otherwise bring the vault back with its recovery key: \
                 `ck auth recover --data-dir <vault folder>`",
            ),
            MasterKeyError::NativeStoreUnavailable { backend, reason } => write!(
                f,
                "{backend} master-key store unavailable: {reason}; sign in as the vault owner and restore access to Windows Credential Manager before retrying; pass --key-path <file> or CK_MASTER_KEY_PATH=<file> to select a checked key file for a new vault (no fallback); a recorded {backend} vault cannot be redirected by an override",
            ),
            MasterKeyError::Io(e) => write!(f, "key resolution io: {e}"),
            MasterKeyError::Csprng => f.write_str("OS CSPRNG failed generating a master key"),
        }
    }
}

impl std::error::Error for MasterKeyError {}

/// A master-key custody backend: the mechanism that holds the 32-byte key (a
/// keychain item, an operator file, a future signed-app delivery, ...).
///
/// A backend does exactly two things — load the existing key and store a freshly
/// generated one on first-run bootstrap — and is handed the vault `data_dir` so a
/// backend that lives on the filesystem can enforce its placement rules (the
/// operator-path backend forbids co-location under the data tree). Everything
/// shared across backends — directory `0700` setup, the CSPRNG key generation, and
/// the `key_id` wrong-key check — lives ABOVE the backend in [`resolve`] /
/// [`bootstrap`], so a new backend implements only its own load/store and inherits
/// all of it. Adding a backend is a new `impl` plus a [`KeySource`] variant; no
/// orchestration changes.
pub trait MasterKeyStore {
    /// Load the key in `slot`, or `None` when that slot is empty. An
    /// unavailable/locked store is [`MasterKeyError::VaultLocked`].
    ///
    /// A master-key store holds TWO slots — `Current` and `Next` — so a key
    /// rotation is crash-safe: the new key is staged in `Next` before the database
    /// is re-wrapped, and only promoted to `Current` after. At any crash point the
    /// resolver can find the slot whose key matches the database's recorded
    /// fingerprint (see [`resolve`]), so the vault never bricks. The common case
    /// (no rotation in flight) just uses `Current`.
    fn load_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
    ) -> Result<Option<MasterKey>, MasterKeyError>;

    /// Whether `slot` has an entry, whatever is in it. The keychain answers this without
    /// opening the entry, so macOS never asks a person for it.
    fn has_entry(&self, data_dir: &Path, slot: KeySlot) -> Result<bool, MasterKeyError> {
        Ok(self.load_slot(data_dir, slot)?.is_some())
    }

    /// Persist `key` to `slot`, REPLACING whatever is there. Replace (not
    /// create-only) is required because a rotation writes `Next` over any stale key
    /// an aborted prior rotation may have left. First-run clobber-safety is enforced
    /// ABOVE the backend (in [`bootstrap`]), not here.
    fn store_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
        key: &MasterKey,
    ) -> Result<(), MasterKeyError>;

    /// Clear `slot` (idempotent — clearing an empty slot is a no-op success).
    fn clear_slot(&self, data_dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError>;
}

/// Which of a master-key store's two slots a key lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySlot {
    /// The active key the vault is normally opened under.
    Current,
    /// The staged key during a rotation handover (the new key, before promotion).
    Next,
}

use operation::SlotNames;

/// The macOS Keychain backend: generic passwords read and written via `security`.
#[derive(Default)]
pub struct KeychainCli(SlotNames);

impl KeychainCli {
    /// The keychain account string for a slot: the `Current` account from the
    /// contract, that account with a `-next` suffix for `Next`.
    fn account_for(slot: KeySlot) -> String {
        match slot {
            KeySlot::Current => crate::contract::KEYCHAIN_ACCOUNT_CURRENT.to_string(),
            KeySlot::Next => format!("{}-next", crate::contract::KEYCHAIN_ACCOUNT_CURRENT),
        }
    }

    /// Derive the per-vault keychain service from the data dir, failing closed if
    /// the directory cannot be canonicalized.
    fn service_for(data_dir: &Path, scope: Option<KeyScope>) -> Result<String, MasterKeyError> {
        let mut service = crate::contract::keychain_service_for(data_dir).ok_or_else(|| {
            MasterKeyError::KeyStoreUnwritable(format!(
                "cannot derive keychain scope: data dir {} is not canonicalizable",
                data_dir.display()
            ))
        })?;
        if let Some(scope) = scope {
            use std::fmt::Write;
            write!(&mut service, "-{scope}").expect("writing to String cannot fail");
        }
        Ok(service)
    }
}

impl MasterKeyStore for KeychainCli {
    fn load_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
    ) -> Result<Option<MasterKey>, MasterKeyError> {
        let service = self.0.service(data_dir)?;
        match load_from_keychain(&KeychainItem::new(&service, &Self::account_for(slot))) {
            Ok(key) => Ok(Some(key)),
            Err(MasterKeyError::NotBootstrapped) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn has_entry(&self, data_dir: &Path, slot: KeySlot) -> Result<bool, MasterKeyError> {
        let service = self.0.service(data_dir)?;
        keychain_has_entry(&KeychainItem::new(&service, &Self::account_for(slot)))
    }

    fn store_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
        key: &MasterKey,
    ) -> Result<(), MasterKeyError> {
        let service = self.0.service(data_dir)?;
        replace_in_keychain(
            &KeychainItem::new(&service, &Self::account_for(slot)),
            key,
            || self.0.check(data_dir),
        )
    }

    fn clear_slot(&self, data_dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        let service = self.0.service(data_dir)?;
        delete_from_keychain(&KeychainItem::new(&service, &Self::account_for(slot)))
    }
}

/// The operator-path backend (v1, headless/server): per-slot key files that MUST
/// live outside the vault data tree. Every op enforces the no-co-location rule
/// against `data_dir` before touching a file.
pub struct OperatorPathStore {
    /// Absolute path to the `Current` key file (64 hex chars = 32 bytes), outside
    /// the data dir. The `Next` slot is the same path with a `.next` suffix.
    pub path: PathBuf,
}

impl OperatorPathStore {
    fn path_for(&self, slot: KeySlot) -> PathBuf {
        match slot {
            KeySlot::Current => self.path.clone(),
            KeySlot::Next => {
                let mut s = self.path.clone().into_os_string();
                s.push(".next");
                PathBuf::from(s)
            }
        }
    }
}

impl MasterKeyStore for OperatorPathStore {
    fn load_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
    ) -> Result<Option<MasterKey>, MasterKeyError> {
        let path = self.path_for(slot);
        ensure_outside_data_dir(&path, data_dir)?;
        match load_from_operator_path(&path) {
            Ok(key) => Ok(Some(key)),
            Err(MasterKeyError::NotBootstrapped) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn store_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
        key: &MasterKey,
    ) -> Result<(), MasterKeyError> {
        let path = self.path_for(slot);
        ensure_outside_data_dir(&path, data_dir)?;
        replace_at_operator_path(&path, key)
    }

    fn clear_slot(&self, data_dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        let path = self.path_for(slot);
        ensure_outside_data_dir(&path, data_dir)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {
                // Make the removal durable: promotion clears `Next` after copying it to
                // `Current`, and a power loss that lost this unlink would resurrect a
                // stale `Next`. Harmless there (it matches nothing), but fsyncing keeps
                // the slot state honest.
                fsync_parent_dir(&path).map_err(MasterKeyError::Io)?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(MasterKeyError::Io(e)),
        }
    }
}

impl KeySource {
    /// Build the [`MasterKeyStore`] backend this source names. The one place that
    /// maps config to a backend instance — a new backend adds a match arm here.
    pub fn backend(&self) -> Box<dyn MasterKeyStore> {
        self.backend_named(SlotNames::default())
    }

    fn backend_named(&self, names: SlotNames) -> Box<dyn MasterKeyStore> {
        match self {
            KeySource::Keychain => Box::new(KeychainCli(names)),
            KeySource::CredentialManager => Box::new(CredentialManager::named(names)),
            KeySource::SecretService => Box::new(SecretService::named(names)),
            KeySource::SystemCredential => Box::new(SystemCredential::named(names)),
            KeySource::Password => Box::new(PasswordStore::named(names)),
            KeySource::OperatorPath { path } => Box::new(OperatorPathStore { path: path.clone() }),
        }
    }

    /// The name of this way of keeping the key, as the `key-source` record has it. For a
    /// key file it leaves out the path.
    pub fn name(&self) -> &'static str {
        match self {
            KeySource::Keychain => "keychain",
            KeySource::CredentialManager => "credential-manager",
            KeySource::SecretService => "secret-service",
            KeySource::SystemCredential => "system-credential",
            KeySource::Password => "password",
            KeySource::OperatorPath { .. } => "file",
        }
    }
}

/// Load the master key, optionally checking it against the vault's recorded
/// fingerprint. Fails closed on a locked store, a missing key, a fingerprint
/// mismatch, or a forbidden key/data co-location.
///
/// This is the simple form used before the database is open (so its key_id is not
/// yet known): it loads the `Current` slot and checks `expected_key_id` if given.
/// Once the database is open, [`resolve_for_db`] is the crash-safe form that picks
/// whichever slot matches the database's recorded fingerprint (so a rotation that
/// crashed mid-handover still resolves).
pub fn resolve(
    config: &ResolverConfig,
    expected_key_id: Option<KeyId>,
) -> Result<MasterKey, MasterKeyError> {
    resolve_with_backend(config, expected_key_id, config.source.backend().as_ref())
}

/// Resolve the daemon's startup key before it migrates the database. An interrupted
/// first bootstrap can be retried only when the database is provably never-keyed.
pub fn resolve_for_startup(
    config: &ResolverConfig,
    db_key_id: Option<KeyId>,
) -> Result<MasterKey, MasterKeyError> {
    if let Some(db_key_id) = db_key_id {
        return resolve_for_db(config, db_key_id);
    }
    match resolve(config, None) {
        Err(MasterKeyError::NotBootstrapped)
            if source_record::check_record(config)?
                && source_record::store_key_state(&config.data_dir)?
                    == StoreKeyState::NeverKeyed =>
        {
            Err(MasterKeyError::SetupIncomplete {
                keychain: matches!(config.source, KeySource::Keychain),
            })
        }
        result => result,
    }
}

fn resolve_with_backend(
    config: &ResolverConfig,
    expected_key_id: Option<KeyId>,
    backend: &dyn MasterKeyStore,
) -> Result<MasterKey, MasterKeyError> {
    read_key_source(&config.data_dir)?;
    let data_dir_exists = resolve_dir_exists(config)?;
    if data_dir_exists {
        // Existing store files need owner-only access even if no key can be loaded.
        ensure_vault_dir(&config.data_dir)?;
    }
    let key = resolve_current(config, expected_key_id, backend)?;
    if data_dir_exists {
        source_record::record_migration(config)?;
    }
    Ok(key)
}

/// Load the current master key when there is no recorded fingerprint, without
/// changing the vault.
pub fn resolve_read_only(config: &ResolverConfig) -> Result<MasterKey, MasterKeyError> {
    resolve_read_only_with(config, config.source.backend().as_ref())
}

fn resolve_read_only_with(
    config: &ResolverConfig,
    backend: &dyn MasterKeyStore,
) -> Result<MasterKey, MasterKeyError> {
    read_key_source(&config.data_dir)?;
    resolve_dir_exists(config)?;
    resolve_current(config, None, backend)
}

fn resolve_dir_exists(config: &ResolverConfig) -> Result<bool, MasterKeyError> {
    let exists = config.data_dir.try_exists().map_err(MasterKeyError::Io)?;
    if !exists && !matches!(config.source, KeySource::OperatorPath { .. }) {
        // Native stores only look up keys scoped to an existing canonical directory.
        return Err(MasterKeyError::NotBootstrapped);
    }
    Ok(exists)
}

fn resolve_current(
    config: &ResolverConfig,
    expected_key_id: Option<KeyId>,
    backend: &dyn MasterKeyStore,
) -> Result<MasterKey, MasterKeyError> {
    let key = backend
        .load_slot(&config.data_dir, KeySlot::Current)?
        .ok_or(MasterKeyError::NotBootstrapped)?;
    if let Some(expected) = expected_key_id {
        let loaded = key.key_id();
        if loaded != expected {
            return Err(MasterKeyError::KeyMismatch { loaded, expected });
        }
    }
    Ok(key)
}

/// Secure the vault directory and record its custody source after a successful key
/// resolution. A writer that resolved the key before creating the store calls this
/// once the store exists.
pub fn record_resolved_key_source(config: &ResolverConfig) -> Result<(), MasterKeyError> {
    read_key_source(&config.data_dir)?;
    ensure_vault_dir(&config.data_dir)?;
    source_record::record_migration(config)
}

/// Crash-safe resolve against an OPEN database's recorded key fingerprint.
///
/// The database stores its master key's fingerprint in plaintext (the sealed
/// audit-key row's `key_id`), so the resolver can tell which key the database is
/// actually sealed under WITHOUT decrypting anything, and pick the matching slot.
/// This is what makes a rotation crash-safe: at any handover crash point the
/// database's fingerprint matches EXACTLY ONE of the two slots, and this returns
/// that key. If NEITHER slot matches, that is a genuine wrong-key/corrupt state
/// ([`MasterKeyError::KeyMismatch`]), not a recoverable handover — fail-closed.
///
/// Tries `Current` first (the common, no-rotation-in-flight case), then `Next`.
pub fn resolve_for_db(
    config: &ResolverConfig,
    db_key_id: KeyId,
) -> Result<MasterKey, MasterKeyError> {
    ensure_vault_dir(&config.data_dir)?;
    let key = resolve_for_db_read_only(config, db_key_id)?;
    source_record::record_migration(config)?;
    Ok(key)
}

/// Select the database's matching key without creating a directory or writing `key-source`.
/// Offline recovery-key commands use this under the writer lease before they can refuse.
pub fn resolve_for_db_read_only(
    config: &ResolverConfig,
    db_key_id: KeyId,
) -> Result<MasterKey, MasterKeyError> {
    resolve_for_db_with(config, db_key_id, config.source.backend().as_ref())
}

fn resolve_for_db_with(
    config: &ResolverConfig,
    db_key_id: KeyId,
    backend: &dyn MasterKeyStore,
) -> Result<MasterKey, MasterKeyError> {
    resolve_db_slots(config, db_key_id, backend, || {
        read_key_source(&config.data_dir).map(drop)
    })
}

fn resolve_db_slots(
    config: &ResolverConfig,
    db_key_id: KeyId,
    backend: &dyn MasterKeyStore,
    check: impl Fn() -> Result<(), MasterKeyError>,
) -> Result<MasterKey, MasterKeyError> {
    // A slot-local load error (a corrupt/unparseable `Current`) must NOT abort the search
    // before the OTHER slot is tried — a mid-handover vault whose matching key lives in
    // `Next` must still recover even if `Current` is damaged. Remember the first load
    // error and keep going; only surface it if NO slot matches (so a genuinely locked
    // store still fails closed as locked, not as a misleading wrong-key).
    let mut load_err: Option<MasterKeyError> = None;
    let mut any_key = false;
    for slot in [KeySlot::Current, KeySlot::Next] {
        check()?;
        match backend.load_slot(&config.data_dir, slot) {
            Ok(Some(key)) if key.key_id() == db_key_id => return Ok(key),
            Ok(Some(_)) => any_key = true,
            Ok(None) => {}
            Err(e @ MasterKeyError::KeySourceInvalid(_)) => return Err(e),
            Err(e) => {
                load_err.get_or_insert(e);
            }
        }
    }
    if load_err.is_none() && !any_key {
        return Err(MasterKeyError::NoKeyVisible {
            expected: db_key_id,
            keychain: matches!(config.source, KeySource::Keychain),
        });
    }
    // No slot's key matches the database's recorded fingerprint. If a slot could not be
    // read at all, surface that (e.g. `VaultLocked` stays a clean back-off signal);
    // otherwise this is a real wrong-key / corrupt state, distinct from a recoverable
    // mid-rotation handover.
    Err(load_err.unwrap_or(MasterKeyError::NoSlotMatchesDb {
        expected: db_key_id,
    }))
}

/// Tidy a crashed-mid-rotation key store BEFORE a new rotation stages into `Next`.
///
/// The two-slot handover is brick-free for a SINGLE rotation, but a rotation that
/// crashed after the database rewrap and before promotion leaves `Current` = the old
/// key and `Next` = the key the database is now sealed under. If a LATER rotation then
/// staged its new key straight into `Next`, it would overwrite the un-promoted key the
/// database depends on, and a crash before that rotation's own rewrap would leave the
/// database matching NEITHER slot — the one bricking window in the scheme.
///
/// This closes it: if the database is sealed under `Next` (rewrapped-not-promoted),
/// promote `Next` to `Current` and clear `Next`, so the store is back to a clean
/// single-key state and the next `stage_next` writes a fresh `Next`. A no-op when the
/// database already matches `Current` (the normal case, or a stale non-matching `Next`
/// that the coming `stage_next` overwrites harmlessly).
///
/// Admin-CLI only: it writes the key store, and only the offline CLI rotates. The
/// daemon's read path never stages a rotation, so it never needs to (and must not)
/// promote slots. Callers invoke this only AFTER a successful `resolve_for_db`, so a
/// matching slot is known to exist; a slot-local read error here is treated as
/// "not this slot" and falls through rather than aborting a recoverable promote.
pub fn heal_pending_rotation(
    config: &ResolverConfig,
    db_key_id: KeyId,
) -> Result<(), MasterKeyError> {
    heal_pending_rotation_with(config, db_key_id, config.source.backend().as_ref())
}

fn heal_pending_rotation_with(
    config: &ResolverConfig,
    db_key_id: KeyId,
    backend: &dyn MasterKeyStore,
) -> Result<(), MasterKeyError> {
    read_key_source(&config.data_dir)?;
    heal_rotation_slots(config, db_key_id, backend)
}

fn heal_rotation_slots(
    config: &ResolverConfig,
    db_key_id: KeyId,
    backend: &dyn MasterKeyStore,
) -> Result<(), MasterKeyError> {
    ensure_vault_dir(&config.data_dir)?;
    let dir = &config.data_dir;
    let load = |slot| match backend.load_slot(dir, slot) {
        Err(e @ MasterKeyError::KeySourceInvalid(_)) => Err(e),
        result => Ok(result.ok().flatten()),
    };

    // Already clean: the database is sealed under `Current`.
    if let Some(cur) = load(KeySlot::Current)? {
        if cur.key_id() == db_key_id {
            return Ok(());
        }
    }
    // The database is sealed under `Next` (rewrapped-not-promoted): promote it so
    // `Current` matches the database and `Next` is free for the new rotation. Promoting
    // is only ever done for a `Next` that MATCHES the database key — never a stale
    // never-used `Next` (that would set `Current` to a key the database is not under).
    if let Some(next) = load(KeySlot::Next)? {
        if next.key_id() == db_key_id {
            backend.store_slot(dir, KeySlot::Current, &next)?;
            backend.clear_slot(dir, KeySlot::Next)?;
            return Ok(());
        }
    }
    // Neither slot holds the database's key: a genuine wrong-key / corrupt-anchor state.
    // Fail closed rather than promote a key the database is not sealed under.
    Err(MasterKeyError::NoSlotMatchesDb {
        expected: db_key_id,
    })
}

/// The store a fresh vault uses on each OS when no key file is given. A vault created
/// before the `key-source` record existed is not affected: it has no record, so it
/// keeps the macOS keychain, or the key file it is started with via `--key-path` or
/// `CK_MASTER_KEY_PATH`.
pub(super) fn native_source_for(platform: &str) -> KeySource {
    match platform {
        "windows" => KeySource::CredentialManager,
        "linux" => KeySource::SecretService,
        _ => KeySource::Keychain,
    }
}

fn key_source_is_supported(source: &KeySource, platform: &str) -> bool {
    match source {
        KeySource::Keychain => platform == "macos",
        KeySource::CredentialManager => platform == "windows",
        KeySource::SecretService | KeySource::SystemCredential | KeySource::Password => {
            platform == "linux"
        }
        KeySource::OperatorPath { .. } => true,
    }
}

/// Refuse to create a new master key in another OS's native store (for example
/// Credential Manager on Linux), before anything is written or recorded. Whether the
/// store is reachable and unlocked is checked separately, by the store itself, before
/// a key is generated.
fn refuse_unsupported_bootstrap(
    source: &KeySource,
    recorded: bool,
    platform: &str,
) -> Result<(), MasterKeyError> {
    if !recorded && !key_source_is_supported(source, platform) {
        return Err(MasterKeyError::KeySourceInvalid(
            "the selected native master-key backend is not supported on this platform; pass --key-path <file> or CK_MASTER_KEY_PATH=<file> to bootstrap a new vault (no fallback)".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryCustodyError {
    Unavailable,
    Occupied,
    CustodyChanged,
}

pub struct RecoveryCustody {
    pub config: ResolverConfig,
    pub current_matches: bool,
    /// The password store writes its key under this new password.
    pub(crate) new_password: Option<NewPassword>,
    pub(crate) custody: Option<Custody>,
    needs_password: bool,
}

/// Create a fresh vault's master key in the selected store. Refuses if a key already
/// exists, and never switches to a key file when the native store is unavailable.
pub fn bootstrap(config: &ResolverConfig) -> Result<MasterKey, MasterKeyError> {
    bootstrap_with_backend(config, config.source.backend().as_ref())
}

fn bootstrap_with_backend(
    config: &ResolverConfig,
    backend: &dyn MasterKeyStore,
) -> Result<MasterKey, MasterKeyError> {
    bootstrap_slots(config, backend, None)
}

fn bootstrap_slots(
    config: &ResolverConfig,
    backend: &dyn MasterKeyStore,
    custody: Option<&Custody>,
) -> Result<MasterKey, MasterKeyError> {
    let publish = || {
        source_record::record_source_checked(&config.data_dir, &config.source, || match custody {
            Some(custody) => custody.recheck(&config.data_dir),
            None => read_key_source(&config.data_dir).map(drop),
        })
    };
    ensure_vault_dir(&config.data_dir)?;
    let recorded = source_record::check_record(config)?;
    let state = source_record::store_key_state(&config.data_dir)?;
    if state == StoreKeyState::Keyed
        && !key_source_is_supported(&config.source, std::env::consts::OS)
    {
        return Err(MasterKeyError::StoreAlreadySealed(config.data_dir.clone()));
    }
    refuse_unsupported_bootstrap(&config.source, recorded, std::env::consts::OS)?;
    let provisioned = if state == StoreKeyState::Keyed {
        // Any other key would only stand in the way of recovering this vault.
        let sealed = || MasterKeyError::StoreAlreadySealed(config.data_dir.clone());
        let key_id = source_record::store_key_id(&config.data_dir)?.ok_or_else(sealed)?;
        match resolve_for_db_with(config, key_id, backend) {
            // A locked password store has the key as well; only its password is missing.
            Ok(_) | Err(MasterKeyError::PasswordNeeded) => true,
            Err(MasterKeyError::NoKeyVisible { .. } | MasterKeyError::NoSlotMatchesDb { .. }) => {
                return Err(sealed())
            }
            Err(error) => return Err(error),
        }
    } else {
        match backend.load_slot(&config.data_dir, KeySlot::Current) {
            Err(MasterKeyError::PasswordNeeded) => true,
            result => result?.is_some(),
        }
    };
    if provisioned {
        // A setup that stopped between the key and the record is finished here. Without
        // the record a vault on Linux would look for its key in the keyring.
        publish()?;
        return Err(MasterKeyError::KeyAlreadyProvisioned(
            "current key slot is already provisioned".to_string(),
        ));
    }
    // Also when no `key-source` record is there: a backup never contains that file, so a
    // sealed vault that came back from one has no record.
    if state != StoreKeyState::NeverKeyed {
        return Err(choice::sealed_elsewhere(&config.data_dir, state));
    }
    let key = MasterKey::generate().map_err(|_| MasterKeyError::Csprng)?;
    backend.store_slot(&config.data_dir, KeySlot::Current, &key)?;
    publish()?;
    Ok(key)
}

/// Stage a rotation's new key into the `Next` slot (rotation step 1), REPLACING any
/// stale key a prior aborted rotation left there. The `Current` slot is untouched,
/// so the vault still opens under the current key until the database is re-wrapped.
pub fn stage_next(config: &ResolverConfig, new_key: &MasterKey) -> Result<(), MasterKeyError> {
    stage_next_with(config, new_key, config.source.backend().as_ref())
}

fn stage_next_with(
    config: &ResolverConfig,
    new_key: &MasterKey,
    backend: &dyn MasterKeyStore,
) -> Result<(), MasterKeyError> {
    read_key_source(&config.data_dir)?;
    ensure_vault_dir(&config.data_dir)?;
    backend.store_slot(&config.data_dir, KeySlot::Next, new_key)
}

/// Promote the `Next` slot to `Current` and clear `Next` (rotation's final step).
/// Reads `Next` and copies it into `Current` within the key store (no key handle
/// needed — the rotation already consumed the new key value). Off the brick-path and
/// idempotent: a crash before promotion still resolves to `Next` (which matches the
/// re-wrapped database); a `Next` already cleared (already promoted) is a no-op.
pub fn promote_next(config: &ResolverConfig) -> Result<(), MasterKeyError> {
    promote_next_with(config, config.source.backend().as_ref())
}

fn promote_next_with(
    config: &ResolverConfig,
    backend: &dyn MasterKeyStore,
) -> Result<(), MasterKeyError> {
    read_key_source(&config.data_dir)?;
    promote_slots(&config.data_dir, backend)
}

fn promote_slots(dir: &Path, backend: &dyn MasterKeyStore) -> Result<(), MasterKeyError> {
    ensure_vault_dir(dir)?;
    let Some(next) = backend.load_slot(dir, KeySlot::Next)? else {
        // Already promoted (next is empty): nothing to do.
        return Ok(());
    };
    backend.store_slot(dir, KeySlot::Current, &next)?;
    backend.clear_slot(dir, KeySlot::Next)?;
    Ok(())
}

/// A path as a person can paste it into the shell of this system.
pub fn shell_quoted(path: &Path) -> String {
    let path = path.to_string_lossy();
    if cfg!(windows) {
        format!("'{}'", path.replace('\'', "''"))
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// Create or tighten the vault directory: `0700` on Unix, owner-only DACL on Windows.
fn ensure_vault_dir(data_dir: &Path) -> Result<(), MasterKeyError> {
    #[cfg(not(windows))]
    std::fs::create_dir_all(data_dir).map_err(MasterKeyError::Io)?;
    #[cfg(windows)]
    {
        subc_os::windows_acl::create_private_dir(data_dir).map_err(MasterKeyError::Io)?;
        subc_os::windows_acl::verify_private_dir(data_dir).map_err(MasterKeyError::Io)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(data_dir, perms).map_err(MasterKeyError::Io)?;
    }
    Ok(())
}

/// Enforce that the operator key file does NOT live in or under the data tree.
/// Resolve the file itself when it exists so a file symlink cannot smuggle the key
/// inside the data dir. For a new key, its parent must already exist because the
/// operator provisions that directory out-of-band (e.g. `/run/secrets`).
pub fn ensure_outside_data_dir(key_path: &Path, data_dir: &Path) -> Result<(), MasterKeyError> {
    let data_canon = match data_dir.canonicalize() {
        Ok(path) => Some(path),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && !data_dir
                    .components()
                    .any(|c| c == std::path::Component::ParentDir) =>
        {
            // No existing key can be under a missing directory. A path with `..`
            // is not conclusive: creating its missing component could resolve to an
            // existing directory, so do not waive the canonical containment check.
            None
        }
        Err(e) => return Err(MasterKeyError::Io(e)),
    };
    let parent = key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| MasterKeyError::KeyPathInvalid("key path has no parent directory".into()))?;
    let parent_canon = parent.canonicalize().map_err(|e| {
        MasterKeyError::KeyPathInvalid(format!(
            "operator key directory {} must exist: {e}",
            parent.display()
        ))
    })?;
    let key_canon = match key_path.canonicalize() {
        Ok(path) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => parent_canon.clone(),
        Err(e) => return Err(MasterKeyError::Io(e)),
    };
    if let Some(data_canon) = data_canon.filter(|dir| key_canon.starts_with(dir)) {
        return Err(MasterKeyError::KeyPathUnderDataDir {
            key_dir: key_canon,
            data_dir: data_canon,
        });
    }
    Ok(())
}

// ---- operator-path store -------------------------------------------------

/// Read and decode the key from an operator-provisioned file. The file holds the
/// 32-byte key as 64 hex characters (trailing whitespace tolerated). A missing
/// file is [`MasterKeyError::NotBootstrapped`]; malformed contents are
/// [`MasterKeyError::InvalidKeyMaterial`]. The raw file bytes are scrubbed after
/// decoding.
fn load_from_operator_path(path: &Path) -> Result<MasterKey, MasterKeyError> {
    use std::io::Read;
    let mut file = match open_checked_key_file(path) {
        Ok(file) => file,
        Err(MasterKeyError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(MasterKeyError::NotBootstrapped)
        }
        Err(e) => return Err(e),
    };
    let mut raw = Zeroizing::new(Vec::new());
    file.read_to_end(&mut raw).map_err(MasterKeyError::Io)?;
    let key_bytes = decode_hex_key(&raw)?;
    Ok(MasterKey::from_bytes(*key_bytes))
}

/// Read an owner-only regular file under the same no-follow and ownership rules as
/// operator key files. The size bound also applies if the file grows after opening.
pub fn read_owner_only_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, MasterKeyError> {
    use std::io::Read;
    let file = open_checked_key_file(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(MasterKeyError::Io)?;
    if bytes.len() as u64 > max_bytes {
        return Err(MasterKeyError::KeyPathUnsafe(
            "owner-only file exceeds size bound".into(),
        ));
    }
    Ok(bytes)
}

#[cfg(unix)]
fn open_checked_key_file(path: &Path) -> Result<std::fs::File, MasterKeyError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let before = std::fs::symlink_metadata(path).map_err(MasterKeyError::Io)?;
    let check = |metadata: &std::fs::Metadata| {
        if !metadata.file_type().is_file() {
            return Err(MasterKeyError::KeyPathUnsafe(format!(
                "{} must be a regular file, not a symlink; provision a regular key file and pass its path",
                path.display()
            )));
        }
        // The effective uid is the custody owner.
        let uid = rustix::process::geteuid().as_raw();
        if metadata.uid() != uid {
            return Err(MasterKeyError::KeyPathUnsafe(format!(
                "{} is owned by uid {}, not effective uid {uid}; run chown {uid} {}",
                path.display(),
                metadata.uid(),
                path.display()
            )));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(MasterKeyError::KeyPathUnsafe(format!(
                "{} has group or other permissions; run chmod 600 {}",
                path.display(),
                path.display()
            )));
        }
        Ok(())
    };
    check(&before)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // O_NOFOLLOW prevents a final-component symlink swap between lstat and open.
    #[cfg(target_os = "linux")]
    options.custom_flags(0x20000);
    #[cfg(target_os = "macos")]
    options.custom_flags(0x100);
    let file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MasterKeyError::Io(e)
        } else {
            MasterKeyError::KeyPathUnsafe(format!(
                "cannot safely open {}: {e}; provision a regular key file owned by the current user, run chmod 600 {}, and retry",
                path.display(), path.display()
            ))
        }
    })?;
    let opened = file.metadata().map_err(MasterKeyError::Io)?;
    check(&opened)?;
    if before.dev() != opened.dev() || before.ino() != opened.ino() {
        return Err(MasterKeyError::KeyPathUnsafe(format!(
            "{} changed while opening; stop replacing the key file and retry",
            path.display()
        )));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_checked_key_file(path: &Path) -> Result<std::fs::File, MasterKeyError> {
    let file = std::fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            MasterKeyError::Io(error)
        } else {
            MasterKeyError::KeyPathUnsafe(format!(
                "cannot safely open {}: {error}; restore a regular key file with owner-only Windows ACLs and read access for the current user, then retry (do not regenerate the key)",
                path.display()
            ))
        }
    })?;
    subc_os::windows_acl::verify_owner_only(&file).map_err(|error| {
        MasterKeyError::KeyPathUnsafe(format!(
            "{} failed owner-only Windows ACL verification: {error}; restore a regular key file owned by the current user, SYSTEM or Administrators, remove inherited and explicit grants to all other users/groups, and retry (do not regenerate the key)",
            path.display()
        ))
    })?;
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_checked_key_file(path: &Path) -> Result<std::fs::File, MasterKeyError> {
    std::fs::File::open(path).map_err(MasterKeyError::Io)
}

/// Map an open failure: an existing file is the "already provisioned" outcome
/// (`create_new` is atomic, so this also closes the check-then-write race the
/// `path.exists()` pre-check leaves open); anything else is unwritable.
fn map_create_new_err(path: &Path, e: std::io::Error) -> MasterKeyError {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        MasterKeyError::KeyAlreadyProvisioned(format!(
            "key file {} already exists; refusing to overwrite",
            path.display()
        ))
    } else {
        MasterKeyError::KeyStoreUnwritable(e.to_string())
    }
}

#[cfg(unix)]
fn write_key_file(path: &Path, bytes: &[u8]) -> Result<(), MasterKeyError> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| map_create_new_err(path, e))?;
    write_and_sync_key_file(f, bytes).map(drop)
}

#[cfg(unix)]
fn write_and_sync_key_file(
    mut f: std::fs::File,
    bytes: &[u8],
) -> Result<std::fs::File, MasterKeyError> {
    use std::io::Write;
    f.write_all(bytes)
        .map_err(|e| MasterKeyError::KeyStoreUnwritable(e.to_string()))?;
    // sync_all (fsync), not flush: `File` has no userspace buffer, so `flush` is a no-op
    // and the bytes could still be lost on power loss before the OS writes them back. The
    // key store is the authority for which key opens the vault, so a staged/promoted slot
    // must be durable before the rename that publishes it.
    f.sync_all().map_err(MasterKeyError::Io)?;
    Ok(f)
}

#[cfg(windows)]
fn write_key_file(path: &Path, bytes: &[u8]) -> Result<(), MasterKeyError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        subc_os::windows_acl::verify_private_dir(parent).map_err(|e| {
            MasterKeyError::KeyStoreUnwritable(format!(
                "{}: {e}; provision an owner-only key parent directory",
                parent.display()
            ))
        })?;
    }
    let mut f =
        subc_os::windows_acl::create_private_file(path).map_err(|e| map_create_new_err(path, e))?;
    f.write_all(bytes)
        .map_err(|e| MasterKeyError::KeyStoreUnwritable(e.to_string()))?;
    f.sync_all().map_err(MasterKeyError::Io)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn write_key_file(path: &Path, bytes: &[u8]) -> Result<(), MasterKeyError> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| map_create_new_err(path, e))?;
    f.write_all(bytes)
        .map_err(|e| MasterKeyError::KeyStoreUnwritable(e.to_string()))?;
    f.sync_all().map_err(MasterKeyError::Io)?;
    Ok(())
}

// ---- keychain store (macOS) ----------------------------------------------

/// The outcome of a keychain `find-generic-password` invocation, classified from
/// its raw exit/output by the PURE [`classify_keychain_find`].
#[derive(Debug, PartialEq, Eq)]
enum KeychainFind<'a> {
    /// The `-w` password line (expected to be the hex key).
    Found(&'a str),
    /// The keychain is locked / interaction is not allowed → fail closed.
    Locked,
    /// No such item → not provisioned yet.
    NotFound,
    /// An unclassified failure.
    Error(String),
}

/// Map a `security find-generic-password` invocation to an outcome. Pure (no I/O),
/// so the locked/not-found/found decision is unit-tested without macOS.
///
/// Residual: the locked-vs-other decision leans on stderr substring matching,
/// which is locale/format-fragile and cannot be validated in CI (no macOS keychain
/// runner). Exit codes are used where stable (44 = not-found). When dogfooding on a
/// real Mac, capture the actual `security` exit/stderr for the locked and
/// duplicate cases and pin the classifiers against those real strings rather than
/// guessing the wire format.
fn classify_keychain_find<'a>(
    code: Option<i32>,
    stdout: &'a str,
    stderr: &str,
) -> KeychainFind<'a> {
    if code == Some(0) {
        return KeychainFind::Found(stdout.trim());
    }
    let haystack = stderr.to_ascii_lowercase();
    // A locked keychain (or any non-interactive denial) must fail closed.
    //
    // EXIT 36 IS THE SAME CONDITION WITH NO STDERR AT ALL, which is how this arm missed
    // it: every test here reads stderr text, and over SSH `security` said nothing.
    // Observed on a real Mac over SSH, 2026-09-04, printing only "security exited with
    // Some(36):" with an empty tail.
    //
    // 36 is not arbitrary, and the model is ALREADY LOAD-BEARING IN THIS FUNCTION
    // WITHOUT HAVING BEEN STATED: an exit status is one byte, so a negative OSStatus
    // arrives truncated to its low byte.
    //
    //   errSecItemNotFound          -25300 & 0xFF = 44   <- the arm below already relies
    //   errSecInteractionNotAllowed -25308 & 0xFF = 36      on exactly this
    //
    // So the numeric and textual forms of -25308 are the same fact, and the string test
    // below stays because a future macOS may print it rather than only returning it.
    if code == Some(36)
        || haystack.contains("interaction")
        || haystack.contains("locked")
        || haystack.contains("not allowed")
        || haystack.contains("-25308")
    {
        return KeychainFind::Locked;
    }
    // errSecItemNotFound is exit 44 and/or the "could not be found" message.
    if code == Some(44) || haystack.contains("could not be found") {
        return KeychainFind::NotFound;
    }
    // NEVER `{code:?}`: that renders as `Some(36)` in an operator's line. The Option is
    // an implementation detail of process exit (None = killed by a signal), and a reader
    // hitting `Some(36)` learns the type of a Rust binding rather than what went wrong.
    let how = match code {
        Some(c) => format!("exited with {c}"),
        None => "was killed by a signal".to_string(),
    };
    let tail = stderr.trim();
    if tail.is_empty() {
        KeychainFind::Error(format!("the `security` command {how} and said nothing"))
    } else {
        KeychainFind::Error(format!("the `security` command {how}: {tail}"))
    }
}

/// Classify a failure to SPAWN the `security` binary.
///
/// `ErrorKind::NotFound` here means the BINARY is absent, never that a keychain item is
/// missing -- a missing item is a non-zero exit from a process that did run, and is
/// classified by [`classify_keychain_find`] instead. The two produce the same io text
/// ("No such file or directory") and mean completely different things, which is what
/// made the Linux report confusing: the reader cannot tell a missing platform from a
/// missing secret.
fn spawn_error(e: std::io::Error) -> MasterKeyError {
    if e.kind() == std::io::ErrorKind::NotFound {
        MasterKeyError::KeychainUnavailable
    } else {
        MasterKeyError::KeychainExec(e.to_string())
    }
}

/// The macOS keychain tool, by absolute path.
///
/// A bare `security` would be resolved through `PATH`, and the operator CLI runs with
/// the caller's environment. So a directory placed earlier on `PATH` would receive the
/// master key on a key write (it is fed on stdin) and could hand back a key of its
/// choosing on a read. `/usr/bin` is on the system volume, which SIP protects. On a
/// platform without it, spawning fails with `NotFound`, which [`spawn_error`] reports
/// as no keychain, exactly as the bare name did.
const SECURITY_BIN: &str = "/usr/bin/security";

struct KeychainItem<'a> {
    service: &'a str,
    account: &'a str,
    #[cfg(all(test, target_os = "macos"))]
    keychain_file: Option<&'a Path>,
}

impl<'a> KeychainItem<'a> {
    fn new(service: &'a str, account: &'a str) -> Self {
        Self {
            service,
            account,
            #[cfg(all(test, target_os = "macos"))]
            keychain_file: None,
        }
    }
}

/// Ask for an entry. Only `-w` opens it, and opening is what can make macOS ask a person
/// to unlock the keychain or to allow the access.
fn find_in_keychain(
    item: &KeychainItem<'_>,
    open_entry: bool,
) -> Result<std::process::Output, MasterKeyError> {
    let mut command = std::process::Command::new(SECURITY_BIN);
    command.args([
        "find-generic-password",
        "-s",
        item.service,
        "-a",
        item.account,
    ]);
    if open_entry {
        command.arg("-w");
    }
    #[cfg(all(test, target_os = "macos"))]
    command.args(item.keychain_file);
    command.output().map_err(spawn_error)
}

fn keychain_has_entry(item: &KeychainItem<'_>) -> Result<bool, MasterKeyError> {
    let output = find_in_keychain(item, false)?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Without `-w` a found entry prints its names and dates. None of that is needed.
    match classify_keychain_find(output.status.code(), "", &stderr) {
        KeychainFind::Found(_) => Ok(true),
        KeychainFind::NotFound => Ok(false),
        KeychainFind::Locked => Err(MasterKeyError::VaultLocked),
        KeychainFind::Error(m) => Err(MasterKeyError::KeychainExec(m)),
    }
}

fn load_from_keychain(item: &KeychainItem<'_>) -> Result<MasterKey, MasterKeyError> {
    let output = find_in_keychain(item, true)?;
    let stdout = Zeroizing::new(output.stdout);
    // Invalid UTF-8 cannot be a hex key. Borrow the output without allocating a
    // lossy copy; the strict hex decoder refuses an empty successful response.
    let stdout_text = std::str::from_utf8(&stdout).unwrap_or("");
    let stderr = String::from_utf8_lossy(&output.stderr);
    match classify_keychain_find(output.status.code(), stdout_text, &stderr) {
        KeychainFind::Found(hex) => {
            let key_bytes = decode_hex_key(hex.as_bytes())?;
            Ok(MasterKey::from_bytes(*key_bytes))
        }
        KeychainFind::Locked => Err(MasterKeyError::VaultLocked),
        KeychainFind::NotFound => Err(MasterKeyError::NotBootstrapped),
        KeychainFind::Error(m) => Err(MasterKeyError::KeychainExec(m)),
    }
}

fn keychain_write_command(
    item: &KeychainItem<'_>,
    key: &MasterKey,
) -> Result<(std::process::Command, Zeroizing<String>), MasterKeyError> {
    let safe_name = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':'))
    };
    if !safe_name(item.service) || !safe_name(item.account) {
        return Err(MasterKeyError::KeyStoreUnwritable(
            "keychain service and account must be nonempty and contain only ASCII letters, digits, hyphens or colons".to_string(),
        ));
    }

    let mut line = Zeroizing::new(format!(
        "add-generic-password -U -s \"{}\" -a \"{}\" -w ",
        item.service, item.account,
    ));
    #[cfg(all(test, target_os = "macos"))]
    let keychain_file = item
        .keychain_file
        .map(|path| {
            path.to_str()
                .filter(|s| !s.contains(|c: char| c.is_control() || matches!(c, '"' | '\\')))
                .ok_or_else(|| {
                    MasterKeyError::KeyStoreUnwritable("unsafe test keychain path".to_string())
                })
        })
        .transpose()?;
    let extra = MASTER_KEY_LEN * 2 + 1;
    #[cfg(all(test, target_os = "macos"))]
    let extra = extra + keychain_file.map_or(0, |path| path.len() + 3);
    // Reserve all remaining space before appending the key so no reallocation leaves a copy.
    line.reserve(extra);
    line.push_str(&encode_hex_key(key));
    #[cfg(all(test, target_os = "macos"))]
    if let Some(path) = keychain_file {
        line.push_str(" \"");
        line.push_str(path);
        line.push('"');
    }
    line.push('\n');

    let mut command = std::process::Command::new(SECURITY_BIN);
    // Interactive mode reads the command from the pipe. A bare -w would make security
    // prompt on the controlling terminal instead, and passing the key on argv exposes it.
    // Discard both streams: an interactive diagnostic could repeat the input command.
    command
        .arg("-i")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    Ok((command, line))
}

/// Create or update a slot. Rotation can overwrite a stale slot; bootstrap separately
/// checks that the current slot is empty before it calls the backend.
fn replace_in_keychain(
    item: &KeychainItem<'_>,
    key: &MasterKey,
    check: impl Fn() -> Result<(), MasterKeyError>,
) -> Result<(), MasterKeyError> {
    use std::io::Write;
    let (mut command, line) = keychain_write_command(item, key)?;
    check()?;
    let mut child = command.spawn().map_err(spawn_error)?;
    let written = child
        .stdin
        .take()
        .ok_or_else(|| MasterKeyError::KeychainExec("no stdin pipe to security".to_string()))?
        .write_all(line.as_bytes());
    drop(line);
    let status = child
        .wait()
        .map_err(|e| MasterKeyError::KeychainExec(e.to_string()))?;
    written.map_err(|e| MasterKeyError::KeychainExec(e.to_string()))?;
    if !status.success() {
        return Err(MasterKeyError::KeyStoreUnwritable(
            "the security command could not write the keychain item".to_string(),
        ));
    }

    // Interactive security can exit successfully even if the add command failed.
    check()?;
    match load_from_keychain(item) {
        Ok(stored) if bool::from(stored.as_bytes().ct_eq(key.as_bytes())) => Ok(()),
        Ok(_) => Err(MasterKeyError::KeyStoreUnwritable(
            "the keychain item did not match the key just written".to_string(),
        )),
        Err(_) => Err(MasterKeyError::KeyStoreUnwritable(
            "could not read back the keychain item after writing it".to_string(),
        )),
    }
}

/// Delete a keychain slot's item (idempotent — a missing item is success).
fn delete_from_keychain(item: &KeychainItem<'_>) -> Result<(), MasterKeyError> {
    let mut command = std::process::Command::new(SECURITY_BIN);
    command.args([
        "delete-generic-password",
        "-s",
        item.service,
        "-a",
        item.account,
    ]);
    #[cfg(all(test, target_os = "macos"))]
    command.args(item.keychain_file);
    let output = command.output().map_err(spawn_error)?;
    if output.status.success() {
        return Ok(());
    }
    // errSecItemNotFound (exit 44 / "could not be found") = already absent = success.
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if output.status.code() == Some(44) || stderr.contains("could not be found") {
        Ok(())
    } else {
        Err(MasterKeyError::KeyStoreUnwritable(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }
}

/// Write a key file, REPLACING any existing file, `0600` on unix, atomically (write
/// a temp sibling then replace the destination with it). Used for a slot write
/// (rotation overwrites `Next`).
fn replace_at_operator_path(path: &Path, key: &MasterKey) -> Result<(), MasterKeyError> {
    let hex = encode_hex_key(key);
    let mut tmp = path.to_path_buf().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    // create_new the temp so a stale temp from a crashed prior write doesn't get
    // appended to; remove any leftover temp first.
    let _ = std::fs::remove_file(&tmp);
    write_key_file(&tmp, hex.as_bytes())?;
    #[cfg(windows)]
    if let Some(parent) = path.parent() {
        subc_os::windows_acl::verify_private_dir(parent).map_err(MasterKeyError::Io)?;
    }
    // The replace must be durable, not just atomic: a power loss after a plain rename
    // returns can still lose the new directory entry, leaving the slot at its old key
    // (or empty). `durable_replace` flushes the temp file, then on Unix renames and
    // fsyncs the parent directory, and on Windows uses MoveFileExW with write-through,
    // where a directory fsync is not available. A plain rename plus a Unix-only
    // directory fsync left Windows slot writes without that guarantee.
    //
    // Any failure, including the durability step after the rename, is REPORTED rather
    // than swallowed: this is a master-key slot write, so "the bytes are published but
    // the publish may not survive a power cut" is exactly the thing a caller must not
    // be told is a clean success. Removing the temp is best effort and harmless once the
    // rename has happened, because the temp name no longer exists then.
    cortexkit_lease::durable_replace(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        MasterKeyError::KeyStoreUnwritable(e.to_string())
    })?;
    Ok(())
}

/// Fsync a path's parent directory to make a remove or a hard-link publish durable.
/// Replacing a file goes through `cortexkit_lease::durable_replace` instead, which
/// also covers Windows.
///
/// Directory fsync is genuinely optional on some filesystems, so a "this platform does
/// not do that" refusal is swallowed: the file bytes were already synced by the caller,
/// so losing the directory fsync degrades durability without threatening integrity.
///
/// A REAL I/O FAILURE IS RETURNED, and the distinction is the point. If every error were
/// swallowed, the write path would report success while silently providing a weaker
/// guarantee than it claims, and no caller could tell an unsupported filesystem from a
/// failing disk — the two would be identical at every call site. On non-unix this is a
/// no-op: Windows has no directory-handle fsync with these semantics.
///
/// THE READ-ONLY OPEN BELOW IS PART OF THE CONTRACT, NOT AN ARBITRARY CHOICE. A directory
/// must be opened read-only to yield a syncable handle; `OpenOptions::write(true)` on a
/// directory fails with `IsADirectory` (EISDIR), which is NOT in the tolerated set and
/// would therefore propagate — breaking every write. The trap is what comes next: someone
/// hitting that failure widens the tolerated set to silence it, and then the function
/// returns Ok while never syncing anything, which is indistinguishable from this version
/// at every call site. Measured on macOS/APFS 2026-08-07: read-only open + `sync_all`
/// returns Ok (directory fsync is genuinely supported here, so this is a real guarantee
/// rather than a no-op), while write-mode open returns EISDIR 21.
fn fsync_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let dir = match std::fs::File::open(parent) {
            Ok(dir) => dir,
            // A directory we cannot open for sync is not itself a durability failure of
            // this write; the bytes are synced and the remove or link already returned.
            Err(e) if is_unsupported(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        match dir.sync_all() {
            Ok(()) => Ok(()),
            Err(e) if is_unsupported(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Does this error mean "the platform/filesystem does not support directory fsync"
/// rather than "the write failed"? EINVAL is what a filesystem without directory-sync
/// support returns, and it arrives as `InvalidInput`.
#[cfg(unix)]
fn is_unsupported(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::InvalidInput
    )
}

// ---- hex helpers ---------------------------------------------------------

/// Encode the master key as 64 lowercase hex characters, in a scrubbed buffer.
fn encode_hex_key(key: &MasterKey) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut s = String::with_capacity(MASTER_KEY_LEN * 2);
    for b in key.as_bytes() {
        let _ = write!(s, "{b:02x}");
    }
    Zeroizing::new(s)
}

/// Decode exactly 64 hex characters (trailing/leading ASCII whitespace tolerated)
/// into a scrubbed 32-byte key. Any other length or a non-hex digit is invalid.
fn decode_hex_key(raw: &[u8]) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, MasterKeyError> {
    let trimmed: &[u8] = {
        let start = raw
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(raw.len());
        let end = raw
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map(|i| i + 1)
            .unwrap_or(start);
        &raw[start..end]
    };
    if trimmed.len() != MASTER_KEY_LEN * 2 {
        return Err(MasterKeyError::InvalidKeyMaterial(format!(
            "expected {} hex chars, got {}",
            MASTER_KEY_LEN * 2,
            trimmed.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    // `as_chunks` over `chunks_exact` so the pair is a `[u8; 2]` and the indexing below
    // is checked at compile time. The remainder is provably empty: the length guard
    // above requires exactly `MASTER_KEY_LEN * 2` bytes.
    let (pairs, _remainder) = trimmed.as_chunks::<2>();
    for (i, chunk) in pairs.iter().enumerate() {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, MasterKeyError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        other => Err(MasterKeyError::InvalidKeyMaterial(format!(
            "non-hex byte 0x{other:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn keychain_write_quotes_safe_names_and_keeps_the_key_off_argv() {
        let service = "cortexkit-credentials:0123456789abcdef";
        let account = KeychainCli::account_for(KeySlot::Next);
        let key = MasterKey::from_bytes([0xab; MASTER_KEY_LEN]);
        let (command, line) = keychain_write_command(&KeychainItem::new(service, &account), &key)
            .expect("derived names are safe");
        let expected = Zeroizing::new(format!(
            "add-generic-password -U -s \"cortexkit-credentials:0123456789abcdef\" -a \"master-key-next\" -w {}\n",
            "ab".repeat(MASTER_KEY_LEN),
        ));
        assert!(
            line.as_str() == expected.as_str(),
            "unexpected command syntax"
        );
        assert_eq!(command.get_program(), SECURITY_BIN);
        assert!(command.get_args().eq(["-i"]), "only -i belongs on argv");

        for unsafe_name in ["", "quoted\"", "with space", "line\nbreak", "a\\b", "é"] {
            for item in [
                KeychainItem::new(unsafe_name, &account),
                KeychainItem::new(service, unsafe_name),
            ] {
                assert!(matches!(
                    keychain_write_command(&item, &key),
                    Err(MasterKeyError::KeyStoreUnwritable(_))
                ));
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_write_read_and_delete_under_a_controlling_terminal() {
        use std::io::IsTerminal;
        use std::process::{Command, Stdio};

        const CHILD_KEYCHAIN: &str = "CK_TEST_PTY_KEYCHAIN_FILE";
        const TEST_NAME: &str =
            "resolver::tests::keychain_write_read_and_delete_under_a_controlling_terminal";
        const FILENAME: &str = "pty-test.keychain-db";

        if let Some(path) = std::env::var_os(CHILD_KEYCHAIN) {
            assert!(std::io::stdin().is_terminal());
            assert!(
                std::fs::File::open("/dev/tty").is_ok(),
                "no controlling terminal"
            );
            let path = PathBuf::from(path)
                .canonicalize()
                .expect("throwaway keychain exists");
            assert_eq!(path.file_name().unwrap(), FILENAME);
            let item = KeychainItem {
                keychain_file: Some(&path),
                ..KeychainItem::new("cortexkit-credentials:1234567890abcdef", "master-key-next")
            };
            assert!(matches!(
                load_from_keychain(&item),
                Err(MasterKeyError::NotBootstrapped)
            ));
            assert!(!keychain_has_entry(&item).expect("look without an entry"));
            for byte in [0x12, 0x34] {
                let key = MasterKey::from_bytes([byte; MASTER_KEY_LEN]);
                replace_in_keychain(&item, &key, || Ok(()))
                    .expect("write to throwaway keychain without prompting");
                let stored = load_from_keychain(&item).expect("find the item without prompting");
                assert!(
                    stored.as_bytes() == key.as_bytes(),
                    "stored key did not match"
                );
                assert!(keychain_has_entry(&item).expect("look at the entry"));
            }
            delete_from_keychain(&item).expect("delete the item without prompting");
            assert!(matches!(
                load_from_keychain(&item),
                Err(MasterKeyError::NotBootstrapped)
            ));
            delete_from_keychain(&item).expect("deleting an absent item succeeds");
            return;
        }

        let scratch = tmp_dir("keychain-pty");
        let path = scratch.path().join(FILENAME);
        let password = "test-password-for-throwaway-keychain";
        let status = Command::new(SECURITY_BIN)
            .args(["create-keychain", "-p", password])
            .arg(&path)
            .status()
            .expect("create throwaway keychain");
        assert!(status.success(), "create-keychain exited with {status}");
        struct DeleteKeychain<'a>(&'a Path);
        impl Drop for DeleteKeychain<'_> {
            fn drop(&mut self) {
                let _ = Command::new(SECURITY_BIN)
                    .arg("delete-keychain")
                    .arg(self.0)
                    .status();
            }
        }
        let _delete = DeleteKeychain(&path);
        let status = Command::new(SECURITY_BIN)
            .args(["unlock-keychain", "-p", password])
            .arg(&path)
            .status()
            .expect("unlock throwaway keychain");
        assert!(status.success(), "unlock-keychain exited with {status}");

        // Run only this test in a child with a controlling terminal. Keep script's input
        // pipe open so EOF cannot close the terminal before the child finishes.
        let mut child = Command::new("/usr/bin/script")
            .args([
                "-q",
                "/dev/null",
                "/usr/bin/perl",
                "-e",
                "alarm 30; exec @ARGV or die $!",
            ])
            .arg(std::env::current_exe().expect("find current test executable"))
            .args(["--exact", TEST_NAME, "--nocapture", "--color", "never"])
            .env(CHILD_KEYCHAIN, &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start test under a pseudo-terminal");
        let _input = child.stdin.take().expect("keep script's input pipe open");
        let output = child.wait_with_output().expect("wait for script");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "PTY test did not pass ({}):\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn keychain_stdout_has_zeroizing_ownership_and_no_secret_copy() {
        // Source ownership is observable without invoking the platform keychain or
        // inspecting an allocation after it has been freed.
        let source = include_str!("resolver.rs")
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap();
        let source: String = source.split_whitespace().collect();
        assert!(source.contains("letstdout=Zeroizing::new(output.stdout);"));
        let classifier = source
            .split("fnclassify_keychain_find")
            .nth(1)
            .unwrap()
            .split("fnspawn_error")
            .next()
            .unwrap();
        assert!(classifier.contains("KeychainFind::Found(stdout.trim())"));
        assert!(!classifier.contains("stdout.trim().to_string()"));
        let reader = source
            .split("fnload_from_keychain")
            .nth(1)
            .unwrap()
            .split("fnreplace_in_keychain")
            .next()
            .unwrap();
        assert!(
            !reader.contains("from_utf8_lossy(&stdout)"),
            "lossy decoding may allocate another secret copy"
        );
    }

    /// Every keychain call spawns the tool by absolute path, never a bare name looked up
    /// through `PATH`, which the caller controls (see [`super::SECURITY_BIN`]).
    ///
    /// The pattern is built by concatenation so this test's own text is not a match.
    #[test]
    fn keychain_tool_is_spawned_by_absolute_path() {
        // The exact path, not just an absolute one: any other absolute path (a writable
        // directory, a look-alike tool) would hand the master key to whatever sits there.
        assert_eq!(super::SECURITY_BIN, "/usr/bin/security");
        let source = include_str!("resolver.rs");
        let bare = format!("{}{}", "Command::new(\"", "security\")");
        assert_eq!(
            source.matches(&bare).count(),
            0,
            "a keychain call spawns `security` via PATH"
        );
        // Positive control: the constant is what the three call sites use, so the scan
        // must find it at least three times, or it is reading the wrong text.
        let pinned = format!("{}{}", "Command::new(", "SECURITY_BIN)");
        assert!(
            source.matches(&pinned).count() >= 3,
            "control: call sites not found"
        );
    }

    /// A locked keychain over SSH is exit 36 with NOTHING on stderr, and no operator
    /// line renders a Rust `Option`.
    ///
    /// Both arms were real. The classifier tested only stderr TEXT, so the silent form
    /// fell to the catch-all and printed `security exited with Some(36):` — a Debug
    /// `Option` in an operator's terminal, teaching them the type of a binding rather
    /// than what went wrong.
    ///
    /// 36 is `errSecInteractionNotAllowed (-25308) & 0xFF`. The truncation model was
    /// already load-bearing here and unstated: the not-found arm keys on exit 44, which
    /// is `errSecItemNotFound (-25300) & 0xFF`. Asserted below so the two arms stand or
    /// fall together rather than one looking like a magic number.
    #[test]
    fn a_silent_exit_36_is_a_locked_keychain_and_no_option_reaches_the_operator() {
        assert_eq!(
            -25308i32 & 0xFF,
            36,
            "the locked arm's code is a truncated OSStatus"
        );
        assert_eq!(
            -25300i32 & 0xFF,
            44,
            "and so is the not-found arm's, already shipped"
        );

        assert!(
            matches!(
                classify_keychain_find(Some(36), "", ""),
                KeychainFind::Locked
            ),
            "exit 36 with no stderr is a locked keychain; falling through to Error is \
             what printed a Debug Option at an operator"
        );

        // The catch-all still has to render SOMETHING, and it must not be a Debug Option.
        let rendered = match classify_keychain_find(Some(99), "", "boom") {
            KeychainFind::Error(m) => m,
            other => panic!("an unclassified code must be an Error, got {other:?}"),
        };
        assert!(
            !rendered.contains("Some("),
            "no operator line may render a Rust Option: {rendered}"
        );
        assert!(
            rendered.contains("99"),
            "the code itself is the useful part and must survive: {rendered}"
        );

        // A signal death has no code at all; that must read as English, not `None`.
        let killed = match classify_keychain_find(None, "", "") {
            KeychainFind::Error(m) => m,
            other => panic!("expected Error, got {other:?}"),
        };
        assert!(
            !killed.contains("None") && killed.contains("signal"),
            "a signal death must say so rather than printing None: {killed}"
        );
    }

    /// The locked-keychain remedy is attached to the case it can fix, and ONLY that case.
    ///
    /// Both arms matter. Without the first an operator on a headless macOS box holds a
    /// platform string with no next step -- the state that stalled `ck setup claustrum`
    /// on a fresh VM. Without the second, a genuine permissions or disk failure would
    /// advise an unlock that cannot work, which costs more than silence.
    #[test]
    fn the_locked_keychain_message_names_its_remedy_and_only_then() {
        let locked = MasterKeyError::KeyStoreUnwritable(
            "SecItemAdd failed: User interaction is not allowed".to_string(),
        );
        let rendered = locked.to_string();
        assert!(
            rendered.contains("security unlock-keychain"),
            "the locked-keychain case must name the command that fixes it: {rendered}"
        );
        assert!(
            rendered.contains("--key-path"),
            "and the headless alternative, since unlocking is not always possible: \
             {rendered}"
        );

        let other = MasterKeyError::KeyStoreUnwritable("permission denied".to_string());
        let rendered = other.to_string();
        assert!(
            !rendered.contains("unlock-keychain"),
            "an unrelated write failure must NOT advise an unlock that cannot help it: \
             {rendered}"
        );
    }

    /// The READ path names the remedy too, not just the write path.
    ///
    /// This is the refusal an operator actually meets. Bootstrap fails once on a locked
    /// keychain; `VaultLocked` is returned by every op that resolves a key to authorize
    /// itself, so it is the message that reaches a person who is trying to USE the vault
    /// rather than provision it. Measured through the daemon on a locked macOS VM: the
    /// operator got `vault is locked (key store unavailable)` and no next step, while
    /// the remedy sat on a variant that path never constructs.
    ///
    /// Unconditional here BECAUSE THE VARIANT HAS ONE ORIGIN: `KeychainFind::Locked`.
    /// The guard that keeps it honest is therefore the one below -- if a future edit
    /// gives `VaultLocked` a second construction site for a cause an unlock cannot fix,
    /// this advice becomes wrong and nothing else would catch it.
    #[test]
    fn the_read_path_lock_names_its_remedy_and_has_only_one_origin() {
        let rendered = MasterKeyError::VaultLocked.to_string();
        assert!(
            rendered.contains("security unlock-keychain"),
            "the refusal an operator meets must name the command that clears it: \
             {rendered}"
        );
        assert!(
            rendered.contains("--key-path"),
            "and the headless alternative, since unlocking is not always possible: \
             {rendered}"
        );

        // The premise the unconditional advice rests on, asserted rather than trusted:
        // this is the only classification that yields VaultLocked.
        assert!(
            matches!(
                classify_keychain_find(Some(36), "", ""),
                KeychainFind::Locked
            ),
            "a silent exit 36 is the locked case"
        );
        for (code, stdout, stderr) in [
            (Some(44), "", ""),
            (Some(99), "", "boom"),
            (Some(0), "deadbeef", ""),
        ] {
            assert!(
                !matches!(
                    classify_keychain_find(code, stdout, stderr),
                    KeychainFind::Locked
                ),
                "only the lock may classify as Locked, else the unlock advice is wrong \
                 for code {code:?}"
            );
        }
    }
    use super::*;
    use crate::test_support::TestTempDir;

    /// A platform with no keychain must SAY SO, and say what to do instead.
    ///
    /// Reported from a real Linux deployment (issue #3): omitting `--key-path` produced
    /// "keychain command failed: No such file or directory", which names a keychain
    /// problem and a missing file when the actual remedy is an operator key file. The
    /// assertion is on the REMEDY being present and the misleading phrasing being
    /// absent, not on exact wording -- a message that merely renames the failure would
    /// still leave the reader hunting a keychain they can never have.
    #[test]
    fn a_missing_security_binary_names_the_key_path_remedy_not_a_keychain_fault() {
        let absent = std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory");
        let msg = spawn_error(absent).to_string();
        assert!(
            msg.contains("--key-path"),
            "a platform without a keychain must name the remedy; got: {msg}"
        );
        assert!(
            !msg.contains("keychain command failed"),
            "must not report a command failure for a command that does not exist; got: {msg}"
        );

        // POSITIVE CONTROL: a real exec failure on a platform that HAS the binary must
        // still classify as an exec fault. Without this, mapping every spawn error to
        // "no keychain here" would pass the assertion above while hiding real faults.
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let msg = spawn_error(denied).to_string();
        assert!(
            msg.contains("keychain command failed"),
            "a genuine exec failure must stay an exec failure; got: {msg}"
        );
    }

    fn tmp_dir(tag: &str) -> TestTempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        TestTempDir::new(format!(
            "ck-cred-resolver-{}-{}-{}",
            std::process::id(),
            tag,
            SEQ.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// A directory fsync that fails for a REAL I/O reason must surface, while a platform
    /// that simply does not support the call must not.
    ///
    /// The distinction is the whole point of the function: if both were swallowed, a
    /// master-key slot write would report clean success while providing a weaker
    /// durability guarantee than it claims, and no caller could tell an unsupported
    /// filesystem from a failing disk.
    #[test]
    #[cfg(unix)]
    fn dir_fsync_reports_real_failures_but_tolerates_unsupported() {
        // POSITIVE ARM. Without it, a function returning Err unconditionally would
        // satisfy every negative assertion below.
        let root = tmp_dir("fsync-ok");
        let file = root.join("slot.key");
        std::fs::write(&file, b"x").unwrap();
        assert!(
            fsync_parent_dir(&file).is_ok(),
            "a real directory must sync cleanly"
        );

        // REAL I/O FAILURE: the parent does not exist, so opening it genuinely fails.
        // This is the case that must NOT be swallowed.
        let missing = root.join("gone").join("slot.key");
        let err = fsync_parent_dir(&missing)
            .expect_err("a parent that cannot be opened is a real failure, not a no-op");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "the underlying error must reach the caller intact, not be flattened"
        );

        // UNSUPPORTED is classified separately from failure. Pinning the mapping rather
        // than a syscall: EINVAL is what a filesystem without directory-sync support
        // returns, and it must read as tolerable.
        assert!(is_unsupported(&std::io::Error::from(
            std::io::ErrorKind::Unsupported
        )));
        assert!(is_unsupported(&std::io::Error::from(
            std::io::ErrorKind::InvalidInput
        )));
        assert!(
            !is_unsupported(&std::io::Error::from(std::io::ErrorKind::NotFound)),
            "a missing path is a failure, not an unsupported platform"
        );
        assert!(
            !is_unsupported(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            "a permissions failure must surface"
        );
        // EISDIR is what a WRITE-mode open of a directory returns. It must stay OUT of the
        // tolerated set: admitting it is how a widened swallow list turns this function
        // into one that never syncs and always reports success.
        assert!(
            !is_unsupported(&std::io::Error::from(std::io::ErrorKind::IsADirectory)),
            "EISDIR means the handle was opened wrongly, not that the platform lacks dir-sync"
        );

        // The open mode is part of the contract: a read-only handle must be syncable on
        // this platform, and the write-mode open that tempts a copier must fail.
        assert!(
            std::fs::File::open(&root)
                .and_then(|d| d.sync_all())
                .is_ok(),
            "a read-only directory handle must be syncable"
        );
        assert_eq!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&root)
                .expect_err("write-mode open of a directory must fail")
                .kind(),
            std::io::ErrorKind::IsADirectory,
            "pinning the failure a copier would hit if they opened the directory for writing"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn operator_path_bootstrap_then_resolve_round_trips() {
        let root = tmp_dir("rt");
        let data_dir = root.join("data");
        let key_dir = root.join("secrets");
        std::fs::create_dir_all(&key_dir).unwrap();
        let config = ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: key_dir.join("master.key"),
            },
        };
        let created = bootstrap(&config).expect("bootstrap");
        let loaded = resolve(&config, Some(created.key_id())).expect("resolve");
        assert_eq!(created.key_id(), loaded.key_id(), "same key round-trips");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn vault_dir_is_created_0700_on_unix() {
        let root = tmp_dir("perm");
        let data_dir = root.join("data");
        ensure_vault_dir(&data_dir).expect("mkdir");
        assert!(data_dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&data_dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "vault dir is owner-only");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn key_under_data_dir_is_rejected() {
        let root = tmp_dir("coloc");
        let data_dir = root.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        // The forbidden case: key file beside store.db, inside the data tree.
        let config = ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: data_dir.join("master.key"),
            },
        };
        match bootstrap(&config) {
            Err(MasterKeyError::KeyPathUnderDataDir { .. }) => {}
            other => panic!("expected KeyPathUnderDataDir, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn key_in_nested_data_subdir_is_rejected() {
        let root = tmp_dir("coloc-nested");
        let data_dir = root.join("data");
        let nested = data_dir.join("keys");
        std::fs::create_dir_all(&nested).unwrap();
        let config = ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: nested.join("master.key"),
            },
        };
        match resolve(&config, None) {
            Err(MasterKeyError::KeyPathUnderDataDir { .. }) => {}
            other => panic!("expected KeyPathUnderDataDir, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_operator_key_is_not_bootstrapped() {
        let root = tmp_dir("absent");
        let data_dir = root.join("data");
        let key_dir = root.join("secrets");
        std::fs::create_dir_all(&key_dir).unwrap();
        let config = ResolverConfig {
            data_dir,
            source: KeySource::OperatorPath {
                path: key_dir.join("master.key"),
            },
        };
        match resolve(&config, None) {
            Err(MasterKeyError::NotBootstrapped) => {}
            other => panic!("expected NotBootstrapped, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wrong_key_id_is_mismatch_and_vault_locked() {
        let root = tmp_dir("mismatch");
        let data_dir = root.join("data");
        let key_dir = root.join("secrets");
        std::fs::create_dir_all(&key_dir).unwrap();
        let config = ResolverConfig {
            data_dir,
            source: KeySource::OperatorPath {
                path: key_dir.join("master.key"),
            },
        };
        bootstrap(&config).expect("bootstrap");
        // Expect a fingerprint that is NOT the stored key's.
        let wrong = MasterKey::from_bytes([0xFE; MASTER_KEY_LEN]).key_id();
        match resolve(&config, Some(wrong)) {
            Err(e @ MasterKeyError::KeyMismatch { .. }) => assert!(e.is_vault_locked()),
            other => panic!("expected KeyMismatch, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_operator_key_is_invalid_material() {
        let root = tmp_dir("corrupt");
        let data_dir = root.join("data");
        let key_dir = root.join("secrets");
        std::fs::create_dir_all(&key_dir).unwrap();
        let key_path = key_dir.join("master.key");
        write_key_file(&key_path, b"not-a-valid-hex-key").unwrap();
        let config = ResolverConfig {
            data_dir,
            source: KeySource::OperatorPath { path: key_path },
        };
        match resolve(&config, None) {
            Err(MasterKeyError::InvalidKeyMaterial(_)) => {}
            other => panic!("expected InvalidKeyMaterial, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bootstrap_refuses_to_clobber_existing_key() {
        let root = tmp_dir("noclobber");
        let data_dir = root.join("data");
        let key_dir = root.join("secrets");
        std::fs::create_dir_all(&key_dir).unwrap();
        let config = ResolverConfig {
            data_dir,
            source: KeySource::OperatorPath {
                path: key_dir.join("master.key"),
            },
        };
        bootstrap(&config).expect("first bootstrap");
        // A second bootstrap must refuse to clobber the existing key (which would
        // brick every record sealed under it), surfacing the distinct
        // already-provisioned signal — symmetric with the keychain backend.
        match bootstrap(&config) {
            Err(MasterKeyError::KeyAlreadyProvisioned(_)) => {}
            other => panic!("expected KeyAlreadyProvisioned on re-bootstrap, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn operator_key_file_is_0600_on_unix() {
        let root = tmp_dir("mode");
        let data_dir = root.join("data");
        let key_dir = root.join("secrets");
        std::fs::create_dir_all(&key_dir).unwrap();
        let key_path = key_dir.join("master.key");
        let config = ResolverConfig {
            data_dir,
            source: KeySource::OperatorPath {
                path: key_path.clone(),
            },
        };
        bootstrap(&config).expect("bootstrap");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "key file is owner-only");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    fn op_config(root: &std::path::Path) -> ResolverConfig {
        let key_dir = root.join("secrets");
        std::fs::create_dir_all(&key_dir).unwrap();
        ResolverConfig {
            data_dir: root.join("data"),
            source: KeySource::OperatorPath {
                path: key_dir.join("master.key"),
            },
        }
    }

    // The two-slot handover's brick-free invariant: at EVERY handover state the
    // database's recorded key_id matches exactly one slot, and resolve_for_db
    // returns that key. These simulate each crash point by leaving the slots in the
    // state a crash at that point would leave them.

    #[test]
    fn resolve_for_db_picks_current_before_rotation() {
        let root = tmp_dir("slot-current");
        let config = op_config(&root);
        let k1 = bootstrap(&config).expect("bootstrap");
        // No rotation in flight: db is under k1, only current is set.
        let got = resolve_for_db(&config, k1.key_id()).expect("resolve");
        assert_eq!(got.key_id(), k1.key_id());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn store_verification_read_only_resolvers_match_existing_slot_selection() {
        let root = tmp_dir("slot-verify-store");
        let keys = root.join("secrets");
        ensure_vault_dir(&keys).unwrap();
        let config = ResolverConfig {
            data_dir: root.join("data"),
            source: KeySource::OperatorPath {
                path: keys.join("master.key"),
            },
        };
        let current = bootstrap(&config).unwrap().key_id();
        let next = MasterKey::generate().unwrap();
        stage_next(&config, &next).unwrap();
        for id in [current, next.key_id()] {
            assert_eq!(resolve_for_db(&config, id).unwrap().key_id(), id);
            assert_eq!(resolve_for_db_read_only(&config, id).unwrap().key_id(), id);
        }
        let unknown = MasterKey::generate().unwrap().key_id();
        for result in [
            resolve_for_db(&config, unknown),
            resolve_for_db_read_only(&config, unknown),
        ] {
            assert!(
                matches!(result, Err(MasterKeyError::NoSlotMatchesDb { expected }) if expected == unknown)
            );
        }

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE vault_secrets(name TEXT, key_id TEXT)")
            .unwrap();
        let id = crate::usable::read_db_key_id_read_only(&conn);
        assert_eq!(id, None);
        assert_eq!(resolve(&config, id).unwrap().key_id(), current);
        assert_eq!(resolve_read_only(&config).unwrap().key_id(), current);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_for_db_after_stage_next_still_picks_current() {
        // Crash point 1: next written, db NOT yet rewrapped (still under k1).
        let root = tmp_dir("slot-staged");
        let config = op_config(&root);
        let k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage");
        // db key_id is still k1 → resolve must pick current (k1), ignoring next.
        let got = resolve_for_db(&config, k1.key_id()).expect("resolve");
        assert_eq!(
            got.key_id(),
            k1.key_id(),
            "current matches the un-rewrapped db"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_for_db_after_db_rewrap_picks_next() {
        // Crash point 2: db rewrapped to k2, both slots present, NOT yet promoted.
        let root = tmp_dir("slot-rewrapped");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage");
        // db is now under k2 (simulated) → resolve must pick next (k2).
        let got = resolve_for_db(&config, k2.key_id()).expect("resolve");
        assert_eq!(got.key_id(), k2.key_id(), "next matches the rewrapped db");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_for_db_after_promote_picks_current() {
        // Crash point 3: promoted (current=k2, next cleared), db under k2.
        let root = tmp_dir("slot-promoted");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage");
        promote_next(&config).expect("promote");
        let got = resolve_for_db(&config, k2.key_id()).expect("resolve");
        assert_eq!(got.key_id(), k2.key_id());
        // next is cleared after promote.
        assert!(config
            .source
            .backend()
            .load_slot(&config.data_dir, KeySlot::Next)
            .unwrap()
            .is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_for_db_with_every_slot_empty_says_no_key_is_visible() {
        // This rig uses an operator key file and neither slot's file exists, so every slot
        // loads empty: the same "nothing visible" outcome a macOS shell outside the
        // owner's login session gets from the keychain. It must not read as "no slot holds
        // the key", which sent an operator hunting for a lost key on a healthy vault. The
        // keychain wording is pinned by the next test.
        let root = tmp_dir("slot-empty");
        let config = op_config(&root);
        let sealed_under = MasterKey::generate().unwrap();
        match resolve_for_db(&config, sealed_under.key_id()) {
            Err(
                e @ MasterKeyError::NoKeyVisible {
                    expected,
                    keychain: false,
                },
            ) => {
                assert_eq!(expected, sealed_under.key_id());
                let msg = e.to_string();
                assert!(msg.contains("no master key is visible"), "{msg}");
                assert!(
                    !msg.contains("login session"),
                    "key-file wording must not blame the login session: {msg}"
                );
                assert!(
                    !msg.contains("no master key slot holds"),
                    "must not claim the key is absent from the store: {msg}"
                );
                assert!(e.is_vault_locked(), "still a clean back-off signal");
            }
            other => panic!("expected NoKeyVisible with every slot empty, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn no_key_visible_on_the_keychain_names_the_login_session() {
        let id = MasterKey::generate().unwrap().key_id();
        let msg = MasterKeyError::NoKeyVisible {
            expected: id,
            keychain: true,
        }
        .to_string();
        assert!(
            msg.contains("login session"),
            "names the likely cause: {msg}"
        );
        assert!(msg.contains("launchctl asuser"), "names the remedy: {msg}");
        assert_eq!(msg.matches(&id.to_hex()).count(), 1, "{msg}");
    }

    #[test]
    fn resolve_for_db_no_matching_slot_fails_closed() {
        // A db key_id matching NEITHER slot is a genuine wrong-key/corrupt state,
        // distinct from a recoverable handover — fail closed, do not brick-loop.
        let root = tmp_dir("slot-nomatch");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let stranger = MasterKey::generate().unwrap();
        match resolve_for_db(&config, stranger.key_id()) {
            Err(e @ MasterKeyError::NoSlotMatchesDb { expected }) => {
                assert_eq!(
                    expected,
                    stranger.key_id(),
                    "must name the key the db needs"
                );
                // The whole point of the separate variant: this path has no loaded key to
                // report, so the message must not claim one. The old shape reported the
                // SAME fingerprint on both sides of "does not match", which is what an
                // operator reads mid-rotation with the vault refusing to open.
                let msg = e.to_string();
                assert!(
                    !msg.contains("does not match"),
                    "must not phrase an absent key as a mismatch: {msg}"
                );
                assert_eq!(
                    msg.matches(&stranger.key_id().to_hex()).count(),
                    1,
                    "the db fingerprint must appear once, not on both sides: {msg}"
                );
                assert!(e.is_vault_locked(), "still a clean back-off signal");
            }
            other => panic!("expected NoSlotMatchesDb on no-matching-slot, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_real_mismatch_still_names_both_keys() {
        // The negative control for the test above: when there IS a loaded key that
        // disagrees, both fingerprints must be reported and they must differ. Without
        // this, collapsing every failure into the single-key variant would pass.
        let root = tmp_dir("slot-realmismatch");
        let config = op_config(&root);
        let real = bootstrap(&config).expect("bootstrap");
        let stranger = MasterKey::generate().unwrap();
        match resolve(&config, Some(stranger.key_id())) {
            Err(MasterKeyError::KeyMismatch { loaded, expected }) => {
                assert_eq!(loaded, real.key_id());
                assert_eq!(expected, stranger.key_id());
                assert_ne!(loaded, expected, "a mismatch names two DIFFERENT keys");
            }
            other => panic!("expected KeyMismatch, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    // The double-rotation brick window and the heal that closes it. The two-slot
    // handover is brick-free for ONE rotation, but a rotation that crashed after the db
    // rewrap and before promotion leaves current=old, next=the-key-the-db-is-under. A
    // LATER rotation staging its new key into `next` would overwrite the key the db
    // depends on. These prove the window exists (negative control) and that
    // heal_pending_rotation closes it (positive control).

    #[test]
    fn without_heal_a_second_rotation_bricks_the_vault() {
        // NEGATIVE CONTROL — reproduce the exact window. A first rotation crashed
        // post-rewrap/pre-promote (current=k1, next=k2, db under k2). A second rotation
        // stages k3 into `next` WITHOUT healing first → current=k1, next=k3, db=k2, and
        // k2 matches NEITHER slot: a brick. This is why cmd_rotate_master_key heals
        // before staging; if this ever stops reproducing, that heal is doing the work.
        let root = tmp_dir("no-heal-brick");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage k2"); // crashed-first-rotation state
        let k3 = MasterKey::generate().unwrap();
        stage_next(&config, &k3).expect("stage k3 without healing"); // overwrites next=k2
                                                                     // db is under k2, but current=k1 and next=k3: neither matches → brick (fail closed).
        match resolve_for_db(&config, k2.key_id()) {
            Err(MasterKeyError::NoSlotMatchesDb { expected }) => {
                assert_eq!(
                    expected,
                    k2.key_id(),
                    "names the key the db is sealed under"
                );
            }
            other => panic!("expected the un-healed double-rotation to brick, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn heal_before_stage_closes_the_double_rotation_brick_window() {
        // POSITIVE CONTROL — the same setup, but heal first. After healing, current is
        // the key the db is sealed under and next is free, so staging the next rotation's
        // key cannot clobber it and a crash resolves cleanly.
        let root = tmp_dir("heal-closes");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage k2"); // current=k1, next=k2, db under k2

        heal_pending_rotation(&config, k2.key_id()).expect("heal a pending rotation");
        let backend = config.source.backend();
        assert_eq!(
            backend
                .load_slot(&config.data_dir, KeySlot::Current)
                .unwrap()
                .unwrap()
                .key_id(),
            k2.key_id(),
            "heal promoted next(k2) to current (the key the db is under)"
        );
        assert!(
            backend
                .load_slot(&config.data_dir, KeySlot::Next)
                .unwrap()
                .is_none(),
            "heal freed the next slot for the coming rotation"
        );

        // The second rotation now stages k3 into the FREED next; db still under k2 =
        // current, so a crash here resolves to current (k2). No brick.
        let k3 = MasterKey::generate().unwrap();
        stage_next(&config, &k3).expect("stage k3 after heal");
        assert_eq!(
            resolve_for_db(&config, k2.key_id()).unwrap().key_id(),
            k2.key_id(),
            "db still resolves to current (k2) with k3 staged in next"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn heal_is_noop_when_db_already_matches_current() {
        let root = tmp_dir("heal-noop");
        let config = op_config(&root);
        let k1 = bootstrap(&config).expect("bootstrap");
        // No pending rotation: db under current (k1), no next. Heal must be a clean no-op.
        heal_pending_rotation(&config, k1.key_id()).expect("heal no-op");
        let backend = config.source.backend();
        assert_eq!(
            backend
                .load_slot(&config.data_dir, KeySlot::Current)
                .unwrap()
                .unwrap()
                .key_id(),
            k1.key_id()
        );
        assert!(backend
            .load_slot(&config.data_dir, KeySlot::Next)
            .unwrap()
            .is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn heal_fails_closed_when_neither_slot_matches() {
        // A db key_id matching neither slot is a genuine wrong-key/corrupt state; heal
        // must refuse rather than promote a key the db is not sealed under.
        let root = tmp_dir("heal-nomatch");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let stranger = MasterKey::generate().unwrap();
        match heal_pending_rotation(&config, stranger.key_id()) {
            Err(MasterKeyError::NoSlotMatchesDb { expected }) => {
                assert_eq!(expected, stranger.key_id());
            }
            other => panic!("heal must fail closed when neither slot matches, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_for_db_continues_past_a_corrupt_current_slot() {
        // A corrupt/unparseable current slot must NOT abort the search before next is
        // tried: a mid-handover vault whose matching key is in next must still recover.
        let root = tmp_dir("slot-corrupt-current");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage k2"); // next=k2
                                                     // Corrupt the current slot file (unparseable hex) — load_slot(Current) now errors.
        let current_path = match &config.source {
            KeySource::OperatorPath { path } => path.clone(),
            _ => unreachable!(),
        };
        std::fs::write(&current_path, b"not-a-valid-hex-key").unwrap();
        // db is under k2 = next: resolve must skip the corrupt current and find next.
        let got = resolve_for_db(&config, k2.key_id()).expect("resolve past corrupt current");
        assert_eq!(got.key_id(), k2.key_id());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// After a rotation that crashed post-rewrap and pre-promote, `resolve` and
    /// `resolve_for_db` DISAGREE -- and that disagreement is a live operational
    /// state, not a theoretical one.
    ///
    /// The daemon boots through `resolve_for_db`, finds the key in `Next`, and
    /// serves normally. The CLI's online admin path calls plain `resolve`, which
    /// reads `Current` only, and gets a key whose fingerprint does not match the
    /// database. Every online admin op is then refused while the vault looks healthy.
    ///
    /// Recorded as a test rather than a fix because the fix is a judgement about
    /// which caller should change, and the state is currently UNREACHABLE in
    /// production only because `rotate-master-key` heals a pending rotation before
    /// staging a new one. That healing runs at the START of the next rotation, so
    /// the window persists for as long as nobody rotates again.
    #[test]
    fn a_crashed_rotation_makes_resolve_and_resolve_for_db_disagree() {
        let dir = tmp_dir("crashed-rotation-disagreement");
        // The key lives OUTSIDE the data dir: bootstrap refuses a key path under it.
        std::fs::create_dir_all(dir.join("keys")).expect("key dir");
        let config = ResolverConfig {
            data_dir: dir.join("vault"),
            source: KeySource::OperatorPath {
                path: dir.join("keys").join("master.key"),
            },
        };
        let k2 = MasterKey::from_bytes([2u8; MASTER_KEY_LEN]);

        bootstrap(&config).expect("bootstrap");
        // The crash cut: the new key is staged into `Next` and the database has been
        // rewrapped under it, but `promote_next` never ran.
        stage_next(&config, &k2).expect("stage");
        let db_says = k2.key_id();

        // The daemon's path finds it.
        let for_db = resolve_for_db(&config, db_says).expect("daemon resolves post-crash");
        assert_eq!(
            for_db.key_id(),
            db_says,
            "resolve_for_db must find the key the database is sealed under"
        );

        // The CLI's online admin path does not.
        let plain = resolve(&config, Some(db_says));
        assert!(
            matches!(plain, Err(MasterKeyError::KeyMismatch { .. })),
            "plain resolve reads Current only, so it cannot authorize an admin op \
             against a database sealed under Next: {plain:?}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn promote_is_idempotent() {
        let root = tmp_dir("slot-promote-idem");
        let config = op_config(&root);
        let _k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage");
        promote_next(&config).expect("promote 1");
        // Promoting again (next already cleared) is a no-op success.
        promote_next(&config).expect("promote 2 idempotent");
        let got = resolve_for_db(&config, k2.key_id()).expect("resolve");
        assert_eq!(got.key_id(), k2.key_id());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Every operator-path slot write replaces the key file with the new key's bytes and
    /// leaves no `.tmp` sibling, whether the slot was empty or held another key. Staging
    /// twice replaces `Next`; promoting replaces `Current`. Runs on every OS, so the
    /// Windows CI job exercises the MoveFileExW write-through replace as well as Unix.
    #[test]
    fn slot_writes_replace_the_key_file_and_leave_no_temp_file() {
        let root = tmp_dir("slot-replace");
        let config = op_config(&root);
        let KeySource::OperatorPath { path } = config.source.clone() else {
            unreachable!("op_config builds an operator-path source")
        };
        let mut next_path = path.clone().into_os_string();
        next_path.push(".next");
        let names = || {
            let mut names: Vec<String> = std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };

        let _k1 = bootstrap(&config).expect("bootstrap");
        let k2 = MasterKey::generate().unwrap();
        let k3 = MasterKey::generate().unwrap();
        stage_next(&config, &k2).expect("stage into an empty Next");
        stage_next(&config, &k3).expect("stage over an existing Next");
        assert_eq!(
            std::fs::read_to_string(&next_path).unwrap(),
            encode_hex_key(&k3).as_str(),
            "the second stage replaced Next"
        );
        assert_eq!(names(), ["master.key", "master.key.next"]);

        promote_next(&config).expect("promote over the existing Current");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            encode_hex_key(&k3).as_str(),
            "promotion replaced Current"
        );
        assert_eq!(names(), ["master.key"], "no temp file is left behind");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hex_round_trips() {
        let key = MasterKey::from_bytes([0x5A; MASTER_KEY_LEN]);
        let hex = encode_hex_key(&key);
        assert_eq!(hex.len(), MASTER_KEY_LEN * 2);
        let decoded = decode_hex_key(hex.as_bytes()).expect("decode");
        assert_eq!(*decoded, [0x5A; MASTER_KEY_LEN]);
    }

    #[test]
    fn hex_decode_tolerates_trailing_newline() {
        let key = MasterKey::from_bytes([0x11; MASTER_KEY_LEN]);
        let mut hex = encode_hex_key(&key).to_string();
        hex.push('\n');
        let decoded = decode_hex_key(hex.as_bytes()).expect("decode with newline");
        assert_eq!(*decoded, [0x11; MASTER_KEY_LEN]);
    }

    #[test]
    fn hex_decode_rejects_wrong_length_and_non_hex() {
        assert!(matches!(
            decode_hex_key(b"abcd"),
            Err(MasterKeyError::InvalidKeyMaterial(_))
        ));
        let bad = vec![b'z'; MASTER_KEY_LEN * 2];
        assert!(matches!(
            decode_hex_key(&bad),
            Err(MasterKeyError::InvalidKeyMaterial(_))
        ));
    }

    // The keychain classifier (pure) — exercised without macOS.
    #[test]
    fn keychain_classifier_maps_outcomes() {
        assert_eq!(
            classify_keychain_find(Some(0), "deadbeef\n", ""),
            KeychainFind::Found("deadbeef")
        );
        assert_eq!(
            classify_keychain_find(Some(44), "", "security: ... could not be found ..."),
            KeychainFind::NotFound
        );
        assert_eq!(
            classify_keychain_find(
                Some(36),
                "",
                "SecKeychainSearchCopyNext: User interaction is not allowed."
            ),
            KeychainFind::Locked
        );
        assert_eq!(
            classify_keychain_find(Some(36), "", "errSecInteractionNotAllowed (-25308)"),
            KeychainFind::Locked
        );
        match classify_keychain_find(Some(1), "", "some other failure") {
            KeychainFind::Error(_) => {}
            other => panic!("expected Error, got {other:?}"),
        }
    }
}

#[cfg(all(test, unix))]
mod key_file_location_tests {
    use super::*;

    #[test]
    fn a_key_file_symlink_into_the_data_tree_is_refused() {
        let root = crate::test_support::TestTempDir::new(format!(
            "key-file-location-{}",
            std::process::id()
        ));
        let data = root.join("data");
        let secrets = root.join("secrets");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&secrets).unwrap();
        let key = data.join("master.key");
        std::fs::write(&key, "a".repeat(64)).unwrap();
        let link = secrets.join("master.key");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        assert!(matches!(
            ensure_outside_data_dir(&link, &data),
            Err(MasterKeyError::KeyPathUnderDataDir { .. })
        ));
        let external = secrets.join("external.key");
        assert!(ensure_outside_data_dir(&external, &data).is_ok());
        std::fs::write(&external, "b".repeat(64)).unwrap();
        assert!(ensure_outside_data_dir(&external, &data).is_ok());
    }
}
