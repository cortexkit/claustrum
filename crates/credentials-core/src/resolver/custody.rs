//! Read the two non-secret records that determine which key names a vault may use.

use super::{source_record::parse_key_source_record, KeySource, MasterKeyError};
use std::{
    fmt,
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod prepare;
mod republish;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use prepare::prepare_separate_vault;

const KEY_SOURCE: &str = "key-source";
const KEY_NAME: &str = "vault-key-name";
const MACHINE_ID: &str = "machine-id";
const V1: &[u8] = b"version:1";
const V2: &[u8] = b"version:2";
const HEX_LEN: usize = b"00000000000000000000000000000000".len();
const KEY_NAME_LEN: usize = b"version:1\nmachine-id:\nscope:\n".len() + HEX_LEN * 2;

fn hex_id(raw: &[u8]) -> Option<[u8; 16]> {
    if raw.len() != HEX_LEN {
        return None;
    }
    let nibble = |digit| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut id = [0; 16];
    let (pairs, _) = raw.as_chunks::<2>();
    for (out, &[high, low]) in id.iter_mut().zip(pairs) {
        *out = nibble(high)? * 16 + nibble(low)?;
    }
    Some(id)
}

fn display_id(id: &[u8; 16], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in id {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// A vault's per-machine key-name scope, encoded as 32 lowercase hex digits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyScope([u8; 16]);

impl KeyScope {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for KeyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_id(&self.0, f)
    }
}

/// The service's machine ID, encoded as 32 lowercase hex digits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MachineId([u8; 16]);

impl FromStr for MachineId {
    type Err = MasterKeyError;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        hex_id(id.as_bytes()).map(Self).ok_or_else(|| {
            MasterKeyError::KeySourceInvalid("machine-id must be 32 lowercase hex digits".into())
        })
    }
}

impl fmt::Display for MachineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_id(&self.0, f)
    }
}

/// The non-secret association between a machine ID and its vault's scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyNameRecord {
    pub machine_id: MachineId,
    pub scope: KeyScope,
}

impl KeyNameRecord {
    pub fn encode(self) -> Vec<u8> {
        format!(
            "version:1\nmachine-id:{}\nscope:{}\n",
            self.machine_id, self.scope
        )
        .into_bytes()
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let [version, machine_id, scope] = three_lines(raw)?;
        if version != V1 {
            return None;
        }
        Some(Self {
            machine_id: MachineId(hex_id(machine_id.strip_prefix(b"machine-id:")?)?),
            scope: KeyScope(hex_id(scope.strip_prefix(b"scope:")?)?),
        })
    }
}

fn three_lines(raw: &[u8]) -> Option<[&[u8]; 3]> {
    let mut lines = raw.strip_suffix(b"\n")?.split(|&b| b == b'\n');
    let three = [lines.next()?, lines.next()?, lines.next()?];
    lines.next().is_none().then_some(three)
}

/// Encode a pending (`None`) or selected scoped key-source record.
pub fn encode_key_source_v2(
    scope: KeyScope,
    source: Option<&KeySource>,
) -> Result<Vec<u8>, MasterKeyError> {
    let name = match source {
        None => "pending",
        Some(KeySource::OperatorPath { .. }) => {
            return Err(MasterKeyError::KeySourceInvalid(
                "an operator key file cannot be recorded for a scoped vault".into(),
            ));
        }
        Some(source) => source.name(),
    };
    Ok(format!("version:2\nscope:{scope}\n{name}\n").into_bytes())
}

#[derive(Debug)]
enum SourceRecord {
    Absent,
    V1(KeySource),
    V2(KeyScope, Option<KeySource>),
    Invalid {
        version: InvalidVersion,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvalidVersion {
    EmptyOrV1,
    V2,
    Unknown,
}

fn parse_source(raw: &[u8]) -> SourceRecord {
    let first = raw.split(|&b| b == b'\n').next().unwrap_or_default();
    if first == V2 {
        if let Some((scope, source)) = parse_v2(raw) {
            return SourceRecord::V2(scope, source);
        }
        return SourceRecord::Invalid {
            version: InvalidVersion::V2,
            reason: "malformed version:2 key-source record".into(),
        };
    }
    let parsed = std::str::from_utf8(raw)
        .map_err(|_| "key-source is not UTF-8".into())
        .and_then(|text| {
            parse_key_source_record(text).map_err(|err| match err {
                MasterKeyError::KeySourceInvalid(reason) => reason,
                other => other.to_string(),
            })
        });
    match parsed {
        Ok(source) => SourceRecord::V1(source),
        Err(reason) => SourceRecord::Invalid {
            version: if raw.is_empty() || first == V1 {
                InvalidVersion::EmptyOrV1
            } else {
                InvalidVersion::Unknown
            },
            reason,
        },
    }
}

fn parse_v2(raw: &[u8]) -> Option<(KeyScope, Option<KeySource>)> {
    let [version, scope, source] = three_lines(raw)?;
    if version != V2 {
        return None;
    }
    let scope = KeyScope(hex_id(scope.strip_prefix(b"scope:")?)?);
    let source = match source {
        b"pending" => None,
        b"keychain" => Some(KeySource::Keychain),
        b"credential-manager" => Some(KeySource::CredentialManager),
        b"secret-service" => Some(KeySource::SecretService),
        b"system-credential" => Some(KeySource::SystemCredential),
        b"password" => Some(KeySource::Password),
        _ => return None,
    };
    Some((scope, source))
}

/// Object observed at `key-source`. Regular files retain their exact bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum SourceObject {
    Absent,
    Regular(Vec<u8>),
    Link,
    NonRegular(fs::FileType),
    Unreadable,
}

/// Why an existing key-name record cannot authorize a scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyNameUnsafe {
    NotRegular,
    NotOwnerOnly,
    Unreadable,
    Malformed,
    MachineIdAbsent,
    MachineIdDamaged,
    FolderComparisonFailed,
}

impl fmt::Display for KeyNameUnsafe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let report = "send a doctor report and do not delete vault-key-name";
        match self {
            Self::NotRegular => write!(f, "vault-key-name is not a regular file; {report}"),
            Self::NotOwnerOnly => write!(f, "vault-key-name is not owner-only; make it readable only for you"),
            Self::Unreadable => write!(f, "vault-key-name cannot be read; {report}"),
            Self::Malformed => write!(f, "vault-key-name is malformed; {report}"),
            Self::MachineIdAbsent => write!(f, "vault-key-name cannot be checked because machine-id is absent; start the CortexKit service, which makes it"),
            Self::MachineIdDamaged => write!(f, "vault-key-name cannot be checked because machine-id is damaged; {report}"),
            Self::FolderComparisonFailed => write!(f, "cannot confirm which vault folder vault-key-name belongs to; {report}"),
        }
    }
}

/// Authority contributed by the key-name record in the caller's data home.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyNameState {
    None,
    Matching(KeyNameRecord),
    Unsafe(KeyNameUnsafe),
}

// A stale record contributes no authority, but a writer must distinguish it
// from an absent path before deciding whether it may replace anything.
#[derive(Clone, Copy)]
enum KeyNameObservation {
    Absent,
    Stale {
        record: KeyNameRecord,
        machine_id: MachineId,
    },
    Matching(KeyNameRecord),
    Unsafe(KeyNameUnsafe),
}

impl KeyNameObservation {
    fn state(self) -> KeyNameState {
        match self {
            Self::Absent | Self::Stale { .. } => KeyNameState::None,
            Self::Matching(record) => KeyNameState::Matching(record),
            Self::Unsafe(cause) => KeyNameState::Unsafe(cause),
        }
    }
}

/// Combined record state, before considering the store or touching a backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CustodyState {
    Absent,
    Pending,
    Selected(KeySource),
    Invalid {
        reason: String,
        recoverable: bool,
        not_this_computer: bool,
    },
}

/// Custody whose key-name authority was checked against an explicit data home.
#[derive(Clone)]
pub struct Custody {
    vault_dir: PathBuf,
    data_home: PathBuf,
    changed: Arc<AtomicBool>,
    scope: Option<KeyScope>,
    key_name: KeyNameObservation,
    ordinary: bool,
    state: CustodyState,
    source: SourceObject,
    source_readable: bool,
}

impl Custody {
    /// Begin an operation by reading both authorities, without touching a key slot.
    pub fn read(vault_dir: &Path, data_home: &Path) -> Self {
        read_checked_custody(vault_dir, data_home, None)
    }

    pub(super) fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    pub(super) fn for_folder(&self, vault_dir: &Path) -> Self {
        Self::read(vault_dir, &self.data_home)
    }

    /// Compare only what decides the names and which `key-source` the operation saw.
    /// In particular, a same-scope key-name record can become current during a read.
    pub fn recheck(&self, vault_dir: &Path) -> Result<(), MasterKeyError> {
        if self.vault_dir != vault_dir {
            return Err(MasterKeyError::KeySourceInvalid(
                "the key custody was checked for another vault folder".into(),
            ));
        }
        if self.changed.load(Ordering::Relaxed) {
            return Err(changed_custody());
        }
        let now = Self::read(vault_dir, &self.data_home);
        if self.scope != now.scope || (self.scope.is_some() && self.source != now.source) {
            // Legacy discovery can discard errors from individual stores. Once a scope
            // change is seen, no later probe in that operation may use the old names.
            self.changed.store(true, Ordering::Relaxed);
            return Err(changed_custody());
        }
        if let CustodyState::Invalid { reason, .. } = now.state() {
            // Legacy recovery can repair the same kinds of records as at entry.
            if !matches!(
                self.state(),
                CustodyState::Invalid {
                    recoverable: true,
                    ..
                }
            ) || !matches!(
                now.state(),
                CustodyState::Invalid {
                    recoverable: true,
                    ..
                }
            ) {
                return Err(MasterKeyError::KeySourceInvalid(reason.clone()));
            }
        }
        Ok(())
    }

    pub(super) fn check_operation(
        &self,
        has_override: bool,
        operation: CustodyOperation,
        allow_selected_scope: bool,
    ) -> Result<(), MasterKeyError> {
        if let CustodyState::Invalid {
            reason,
            recoverable,
            ..
        } = self.state()
        {
            if !(*recoverable && self.scope().is_none() && operation == CustodyOperation::Recovery)
            {
                return Err(MasterKeyError::KeySourceInvalid(reason.clone()));
            }
        }
        if self.scope().is_some() {
            self.check_scoped_override(has_override)?;
            if !allow_selected_scope {
                return Err(not_supported());
            }
            if matches!(self.state(), CustodyState::Pending) {
                return Err(MasterKeyError::KeySourceInvalid(
                    "finish setup with `ck auth bootstrap`, or run `ck auth recover` if a backup was restored here".into(),
                ));
            }
        }
        self.recheck(&self.vault_dir)
    }

    pub(super) fn check_scoped_override(&self, has_override: bool) -> Result<(), MasterKeyError> {
        if self.scope().is_some() && has_override {
            return Err(MasterKeyError::KeySourceConflict {
                recorded: "a scoped vault".into(),
                requested: "an operator key file".into(),
            });
        }
        Ok(())
    }

    /// Validate an operation that still only implements unscoped custody.
    pub fn require_legacy(
        &self,
        has_override: bool,
        operation: CustodyOperation,
    ) -> Result<(), MasterKeyError> {
        self.check_operation(has_override, operation, false)
    }

    /// Validate the records before recovery opens the store or touches any key.
    pub fn validate_recovery(&self, has_override: bool) -> Result<(), MasterKeyError> {
        if let CustodyState::Invalid {
            reason,
            recoverable: false,
            ..
        } = self.state()
        {
            return Err(MasterKeyError::KeySourceInvalid(reason.clone()));
        }
        self.check_scoped_override(has_override)?;
        self.recheck(&self.vault_dir)
    }
    pub fn scope(&self) -> Option<KeyScope> {
        self.scope
    }

    pub fn key_name(&self) -> KeyNameState {
        self.key_name.state()
    }

    pub fn is_ordinary(&self) -> bool {
        self.ordinary
    }

    /// Whether this data home's machine ID can be read under the custody rules.
    pub fn machine_id_is_readable(&self) -> bool {
        read_machine_id(&self.data_home.join("cortexkit").join(MACHINE_ID)).is_ok()
    }

    pub fn state(&self) -> &CustodyState {
        &self.state
    }

    pub fn source_object(&self) -> &SourceObject {
        &self.source
    }

    /// Begin using the selected record this operation just published, not another
    /// record that landed between the publication and the readback.
    pub(super) fn read_setup_publication(
        &self,
        source: &KeySource,
        bytes: Vec<u8>,
    ) -> Result<Self, MasterKeyError> {
        let now = Self::read(&self.vault_dir, &self.data_home);
        if self.scope != now.scope
            || now.source != SourceObject::Regular(bytes)
            || now.state != CustodyState::Selected(source.clone())
        {
            return Err(changed_custody());
        }
        Ok(now)
    }

    /// True for a well-formed record, independent of the key-name authority.
    pub fn source_is_readable(&self) -> bool {
        self.source_readable
    }
}

fn changed_custody() -> MasterKeyError {
    MasterKeyError::KeySourceInvalid(
        "the vault's key custody changed during the operation; try again".into(),
    )
}

/// Legacy resolver input: only `key-source` was examined, not the key-name record.
pub struct SourceOnlyCustody {
    record: SourceRecord,
    source: SourceObject,
}

impl SourceOnlyCustody {
    pub fn source_object(&self) -> &SourceObject {
        &self.source
    }

    pub(super) fn legacy_source(
        self,
        operation: CustodyOperation,
    ) -> Result<Option<KeySource>, MasterKeyError> {
        match self.record {
            SourceRecord::Absent => Ok(None),
            SourceRecord::V1(source) => Ok(Some(source)),
            SourceRecord::V2(..) => Err(not_supported()),
            SourceRecord::Invalid {
                version: InvalidVersion::EmptyOrV1,
                ..
            } if operation == CustodyOperation::Recovery => Ok(None),
            SourceRecord::Invalid { reason, .. } => Err(MasterKeyError::KeySourceInvalid(reason)),
        }
    }

    pub(super) fn refuse_scoped(&self) -> Result<(), MasterKeyError> {
        match &self.record {
            SourceRecord::V2(..) => Err(not_supported()),
            SourceRecord::Invalid { reason, version } if *version != InvalidVersion::EmptyOrV1 => {
                Err(MasterKeyError::KeySourceInvalid(reason.clone()))
            }
            _ => Ok(()),
        }
    }
}

/// A source-only read cannot be used in place of checked custody.
pub enum CustodyRead {
    Checked(Custody),
    SourceOnly(SourceOnlyCustody),
}

/// Read custody without looking in a key slot or creating anything. `None` means
/// the key-name record was not looked at; a missing `key-source` on that path
/// does not establish that the vault is unscoped.
pub fn read_custody(vault_dir: &Path, data_home: Option<&Path>) -> CustodyRead {
    match data_home {
        Some(home) => CustodyRead::Checked(read_checked_custody(vault_dir, home, None)),
        None => CustodyRead::SourceOnly(read_source_only(vault_dir)),
    }
}

pub(super) fn read_source_only(vault_dir: &Path) -> SourceOnlyCustody {
    let (source, record) = read_source(vault_dir, true, None);
    SourceOnlyCustody { record, source }
}

pub(crate) fn require_legacy_recovery_source(vault_dir: &Path) -> Result<(), MasterKeyError> {
    read_source_only(vault_dir)
        .legacy_source(CustodyOperation::Recovery)
        .map(drop)
}

/// A diagnostic can bound how much of a damaged record it reads. This is the
/// same custody decision, treating an overlong record as unreadable.
pub fn read_custody_for_diagnostics(
    vault_dir: &Path,
    data_home: &Path,
    max_source_bytes: usize,
) -> Custody {
    read_checked_custody(vault_dir, data_home, Some(max_source_bytes))
}

/// Whether the caller can repair a legacy record after confirming the old key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CustodyOperation {
    Normal,
    Recovery,
}

/// Guard a caller that still uses legacy slot names. A v2 record (or matching
/// key-name record alone) must not send such a caller to a legacy key slot.
pub fn require_unscoped_custody(
    vault_dir: &Path,
    data_home: &Path,
    has_override: bool,
    operation: CustodyOperation,
) -> Result<(), MasterKeyError> {
    Custody::read(vault_dir, data_home).require_legacy(has_override, operation)
}

fn not_supported() -> MasterKeyError {
    MasterKeyError::KeySourceInvalid("this operation does not support a scoped vault".into())
}

fn read_checked_custody(
    vault_dir: &Path,
    data_home: &Path,
    max_source_bytes: Option<usize>,
) -> Custody {
    let root = data_home.join("cortexkit");
    let (ordinary, key_name_observation) = read_key_name(vault_dir, &root);
    let key_name = key_name_observation.state();
    let (source, record) = read_source(vault_dir, key_name == KeyNameState::None, max_source_bytes);
    let source_readable = matches!(record, SourceRecord::V1(_) | SourceRecord::V2(..));
    let record_scope = match &record {
        SourceRecord::V2(scope, _) => Some(*scope),
        _ => None,
    };
    let matching = match key_name {
        KeyNameState::Matching(record) => Some(record.scope),
        _ => None,
    };
    let scope = matching.or(record_scope);
    let invalid = |reason, recoverable, not_this_computer| CustodyState::Invalid {
        reason,
        recoverable,
        not_this_computer,
    };
    let wrong = || {
        invalid(
            "the vault's key record doesn't belong to this computer; \
             if the store is keyed, run `ck auth recover`; \
             if the store has never been keyed, move key-source out of the vault folder and run `ck auth bootstrap`".into(),
            true,
            true,
        )
    };
    let state = match (key_name, record) {
        (KeyNameState::Unsafe(cause), record)
            if cause == KeyNameUnsafe::FolderComparisonFailed
                || !matches!(record, SourceRecord::V2(_, Some(_))) =>
        {
            invalid(cause.to_string(), false, false)
        }
        (_, SourceRecord::Absent) if matching.is_some() => CustodyState::Pending,
        (_, SourceRecord::Absent) => CustodyState::Absent,
        (_, SourceRecord::V1(_)) if matching.is_some() => wrong(),
        (_, SourceRecord::V1(source)) => CustodyState::Selected(source),
        (_, SourceRecord::V2(scope, _)) if matching.is_some_and(|id| id != scope) => wrong(),
        (_, SourceRecord::V2(_, None)) => CustodyState::Pending,
        (_, SourceRecord::V2(_, Some(source))) => CustodyState::Selected(source),
        (_, SourceRecord::Invalid { version, .. })
            if matching.is_some() && version != InvalidVersion::Unknown =>
        {
            wrong()
        }
        (_, SourceRecord::Invalid { version, reason }) => {
            invalid(reason, version == InvalidVersion::EmptyOrV1, false)
        }
    };
    Custody {
        vault_dir: vault_dir.to_owned(),
        data_home: data_home.to_owned(),
        changed: Arc::default(),
        scope,
        key_name: key_name_observation,
        ordinary,
        state,
        source,
        source_readable,
    }
}

fn canonical_leaf(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(canonical) => Ok(canonical),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // A dangling link is not a missing directory with this spelling.
            match fs::symlink_metadata(path) {
                Err(missing) if missing.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(err),
            }
            let absolute = std::path::absolute(path)?;
            match (absolute.parent(), absolute.file_name()) {
                (Some(parent), Some(name)) => Ok(parent.canonicalize()?.join(name)),
                _ => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

fn read_key_name(vault_dir: &Path, root: &Path) -> (bool, KeyNameObservation) {
    let path = root.join(KEY_NAME);
    let metadata = fs::symlink_metadata(&path);
    let ordinary = canonical_leaf(&root.join(crate::contract::MODULE_ID))
        .and_then(|expected| canonical_leaf(vault_dir).map(|actual| actual == expected));
    if matches!(&metadata, Err(err) if err.kind() == io::ErrorKind::NotFound) {
        return (ordinary.unwrap_or(false), KeyNameObservation::Absent);
    }
    match ordinary {
        Ok(false) => (false, KeyNameObservation::Absent),
        Ok(true) => (true, read_ordinary_key_name(&path, metadata, root)),
        Err(_) => (
            false,
            KeyNameObservation::Unsafe(KeyNameUnsafe::FolderComparisonFailed),
        ),
    }
}

fn read_ordinary_key_name(
    path: &Path,
    metadata: io::Result<Metadata>,
    root: &Path,
) -> KeyNameObservation {
    use KeyNameUnsafe as Unsafe;
    let read = || {
        let before = metadata.map_err(|_| Unsafe::Unreadable)?;
        if !is_regular(&before) {
            return Err(Unsafe::NotRegular);
        }
        #[cfg(unix)]
        if !owner_only_metadata(&before) {
            return Err(Unsafe::NotOwnerOnly);
        }
        let file = open_regular(path, false, &before).map_err(|_| Unsafe::Unreadable)?;
        if !owner_only(&file).map_err(|_| Unsafe::Unreadable)? {
            return Err(Unsafe::NotOwnerOnly);
        }
        let raw = read_prefix(file, KEY_NAME_LEN).map_err(|_| Unsafe::Unreadable)?;
        let record = KeyNameRecord::decode(&raw).ok_or(Unsafe::Malformed)?;
        let id = read_machine_id(&root.join(MACHINE_ID))?;
        Ok(if record.machine_id == id {
            KeyNameObservation::Matching(record)
        } else {
            KeyNameObservation::Stale {
                record,
                machine_id: id,
            }
        })
    };
    read().unwrap_or_else(KeyNameObservation::Unsafe)
}

fn read_machine_id(path: &Path) -> Result<MachineId, KeyNameUnsafe> {
    use KeyNameUnsafe as Unsafe;
    let before = fs::symlink_metadata(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => Unsafe::MachineIdAbsent,
        _ => Unsafe::MachineIdDamaged,
    })?;
    let file = open_regular(path, false, &before).map_err(|_| Unsafe::MachineIdDamaged)?;
    let raw = read_prefix(file, HEX_LEN + 1).map_err(|_| Unsafe::MachineIdDamaged)?;
    hex_id(raw.strip_suffix(b"\n").unwrap_or(&raw))
        .map(MachineId)
        .ok_or(Unsafe::MachineIdDamaged)
}

// Read one byte past the grammar's maximum so a valid prefix cannot hide extra bytes.
fn read_prefix(file: File, max: usize) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    file.take(max.saturating_add(1) as u64)
        .read_to_end(&mut raw)?;
    Ok(raw)
}

fn read_source(
    vault_dir: &Path,
    allow_v1_link: bool,
    max_bytes: Option<usize>,
) -> (SourceObject, SourceRecord) {
    let path = vault_dir.join(KEY_SOURCE);
    let invalid = |object, reason: &str| {
        (
            object,
            SourceRecord::Invalid {
                version: InvalidVersion::Unknown,
                reason: reason.into(),
            },
        )
    };
    let before = match fs::symlink_metadata(&path) {
        Ok(before) => before,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return (SourceObject::Absent, SourceRecord::Absent);
        }
        Err(_) => return invalid(SourceObject::Unreadable, "key-source cannot be read"),
    };
    let follow = before.file_type().is_symlink();
    let target;
    let before = if follow {
        if !allow_v1_link {
            return invalid(
                SourceObject::Link,
                "key-source must not be a link when vault-key-name counts",
            );
        }
        target = match fs::metadata(&path) {
            Ok(target) => target,
            Err(_) => return invalid(SourceObject::Link, "key-source link has no readable target"),
        };
        &target
    } else {
        &before
    };
    if !is_regular(before) {
        return invalid(
            if follow {
                SourceObject::Link
            } else {
                SourceObject::NonRegular(before.file_type())
            },
            "key-source must be a regular file",
        );
    }
    let raw = open_regular(&path, follow, before).and_then(|mut file| match max_bytes {
        Some(max) => read_prefix(file, max),
        None => {
            let mut raw = Vec::new();
            file.read_to_end(&mut raw)?;
            Ok(raw)
        }
    });
    let Ok(raw) = raw else {
        return invalid(
            if follow {
                SourceObject::Link
            } else {
                SourceObject::Unreadable
            },
            "key-source cannot be read",
        );
    };
    if max_bytes.is_some_and(|max| raw.len() > max) {
        return invalid(
            if follow {
                SourceObject::Link
            } else {
                SourceObject::Unreadable
            },
            "key-source exceeds the diagnostic read bound",
        );
    }
    let record = parse_source(&raw);
    match (follow, record) {
        (true, record @ SourceRecord::V1(_)) => (SourceObject::Link, record),
        (true, _) => invalid(
            SourceObject::Link,
            "only a valid version:1 key-source may be reached through a link",
        ),
        (false, record) => (SourceObject::Regular(raw), record),
    }
}

fn open_regular(path: &Path, follow: bool, before: &Metadata) -> io::Result<File> {
    let not_regular = || io::Error::other("not a regular file");
    if !is_regular(before) {
        return Err(not_regular());
    }
    let file = open_record(path, follow)?;
    let opened = file.metadata()?;
    if !is_regular(&opened) {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(io::Error::other("record changed while opening"));
        }
    }
    Ok(file)
}

#[cfg(unix)]
fn open_record(path: &Path, follow: bool) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};
    // Never block on a FIFO swapped in between the metadata check and open.
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if !follow {
        flags |= OFlags::NOFOLLOW;
    }
    Ok(open(path, flags, Mode::empty())?.into())
}

#[cfg(windows)]
fn open_record(path: &Path, follow: bool) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let flags = if follow {
        0
    } else {
        FILE_FLAG_OPEN_REPARSE_POINT
    };
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_record(path: &Path, _follow: bool) -> io::Result<File> {
    File::open(path)
}

fn is_regular(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    metadata.is_file()
}

#[cfg(unix)]
fn owner_only(file: &File) -> io::Result<bool> {
    Ok(owner_only_metadata(&file.metadata()?))
}

#[cfg(unix)]
fn owner_only_metadata(metadata: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & 0o077 == 0
}

#[cfg(windows)]
fn owner_only(file: &File) -> io::Result<bool> {
    Ok(subc_os::windows_acl::verify_owner_only(file).is_ok())
}

#[cfg(not(any(unix, windows)))]
fn owner_only(_file: &File) -> io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests;
