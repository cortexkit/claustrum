//! Validated inputs for a restore into a running vault. The caller authorizes the run;
//! this module only validates its shape and binds the supplied context to the receipt.

use crate::decode_lower_hex_32;
use crate::secret::Secret;
use crate::store::module_secrets::ModuleSecretOwner;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt};

const RESTORE_CONTEXT_MIN_ID_BYTES: usize = 1;
const RESTORE_CONTEXT_MAX_ID_BYTES: usize = 128;
const RESTORE_CONTEXT_MIN_PREFIX_BYTES: usize = 2;
const RESTORE_CONTEXT_MAX_PREFIX_BYTES: usize = 128;
const RESTORE_CONTEXT_MAX_PREFIXES_PER_MODULE: usize = 16;
const RESTORE_CONTEXT_MAX_PREFIX_MAP_BYTES: usize = 256 * 1024;
const RECEIPT_BINDING_DOMAIN: &[u8] = b"ck-vault-restore-receipt/v1";

/// A refused restore context. No variant carries the input or an underlying error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreContextError {
    InvalidRestoreRunId,
    InvalidMachineId,
    SameMachine,
    InvalidPlanDigest,
    InvalidDocumentDigest,
    InvalidModuleId,
    InvalidPrefix,
    TooManyPrefixes,
    PrefixMapTooLarge,
}

impl fmt::Display for RestoreContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRestoreRunId => "invalid restore run id",
            Self::InvalidMachineId => "invalid restore machine id",
            Self::SameMachine => "restore source and target must be different machines",
            Self::InvalidPlanDigest => "invalid restore plan digest",
            Self::InvalidDocumentDigest => "invalid restore document digest",
            Self::InvalidModuleId => "invalid restore module id",
            Self::InvalidPrefix => "invalid restore module prefix",
            Self::TooManyPrefixes => "too many restore prefixes for one module",
            Self::PrefixMapTooLarge => "restore module prefix map is too large",
        })
    }
}

impl std::error::Error for RestoreContextError {}

/// The service's id for one restore (`restore_run` in the handoff), not the backup id.
#[derive(Debug)]
pub struct RestoreRunId(Secret<String>);

impl RestoreRunId {
    pub fn new(value: &str) -> Result<Self, RestoreContextError> {
        if !valid_id(value) {
            return Err(RestoreContextError::InvalidRestoreRunId);
        }
        Ok(Self(Secret::new(value.to_owned())))
    }
}

/// The id of one machine in the caller's confirmed restore context.
#[derive(Debug)]
pub struct RestoreMachineId(Secret<String>);

impl RestoreMachineId {
    pub fn new(value: &str) -> Result<Self, RestoreContextError> {
        if !valid_id(value) {
            return Err(RestoreContextError::InvalidMachineId);
        }
        Ok(Self(Secret::new(value.to_owned())))
    }
}

fn valid_id(value: &str) -> bool {
    (RESTORE_CONTEXT_MIN_ID_BYTES..=RESTORE_CONTEXT_MAX_ID_BYTES).contains(&value.len())
}

/// The digest of the confirmed plan, which identifies the signed backup.
#[derive(Debug)]
pub struct RestorePlanDigest(Secret<[u8; 32]>);

impl RestorePlanDigest {
    pub fn from_hex(value: &str) -> Result<Self, RestoreContextError> {
        decode_lower_hex_32(value)
            .map(|digest| Self(Secret::new(digest)))
            .ok_or(RestoreContextError::InvalidPlanDigest)
    }
}

/// The digest of the prepared handoff document, separate from the plan digest.
#[derive(Debug)]
pub struct RestoreDocumentDigest(Secret<[u8; 32]>);

impl RestoreDocumentDigest {
    pub fn from_hex(value: &str) -> Result<Self, RestoreContextError> {
        decode_lower_hex_32(value)
            .map(|digest| Self(Secret::new(digest)))
            .ok_or(RestoreContextError::InvalidDocumentDigest)
    }
}

/// The canonical set of allowed module secret-name prefixes in the confirmed plan.
pub struct RestoreModulePrefixes(Vec<ModulePrefixes>);

struct ModulePrefixes {
    owner: ModuleSecretOwner,
    prefixes: Vec<Secret<String>>,
}

impl fmt::Debug for RestoreModulePrefixes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RestoreModulePrefixes(<redacted>)")
    }
}

impl RestoreModulePrefixes {
    /// Validate the map as supplied, including duplicate prefixes and empty lists.
    pub fn new(map: BTreeMap<String, Vec<String>>) -> Result<Self, RestoreContextError> {
        let mut modules = Vec::new();
        let mut remaining = RESTORE_CONTEXT_MAX_PREFIX_MAP_BYTES;
        for (module, prefixes) in map {
            let owner = ModuleSecretOwner::new(&module)
                .map_err(|_| RestoreContextError::InvalidModuleId)?;
            spend_prefix_budget(&mut remaining, module.len())?;
            if prefixes.len() > RESTORE_CONTEXT_MAX_PREFIXES_PER_MODULE {
                return Err(RestoreContextError::TooManyPrefixes);
            }
            let mut validated = Vec::with_capacity(prefixes.len());
            for prefix in prefixes {
                let prefix = Secret::new(prefix);
                if !valid_prefix(prefix.expose().as_bytes()) {
                    return Err(RestoreContextError::InvalidPrefix);
                }
                spend_prefix_budget(&mut remaining, prefix.expose().len())?;
                validated.push(prefix);
            }
            modules.push(ModulePrefixes {
                owner,
                prefixes: validated,
            });
        }

        // The map already orders module ids by byte. An empty list admits nothing.
        modules.retain(|module| !module.prefixes.is_empty());
        for module in &mut modules {
            module
                .prefixes
                .sort_unstable_by(|a, b| a.expose().as_bytes().cmp(b.expose().as_bytes()));
            module.prefixes.dedup();
        }
        Ok(Self(modules))
    }
}

fn spend_prefix_budget(remaining: &mut usize, bytes: usize) -> Result<(), RestoreContextError> {
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or(RestoreContextError::PrefixMapTooLarge)?;
    Ok(())
}

fn valid_prefix(bytes: &[u8]) -> bool {
    (RESTORE_CONTEXT_MIN_PREFIX_BYTES..=RESTORE_CONTEXT_MAX_PREFIX_BYTES).contains(&bytes.len())
        && matches!(bytes.last(), Some(b'.' | b'-'))
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
}

/// Opaque validated context for one authorized restore. Only the same-computer case
/// retains a machine ID, to check ownership of machine-bound items.
#[derive(Debug)]
pub struct RestoreRunContext {
    run_id: RestoreRunId,
    plan_digest: RestorePlanDigest,
    module_prefixes: RestoreModulePrefixes,
    binding: Secret<[u8; 32]>,
    this_computer: Option<RestoreMachineId>,
}

enum Source {
    Another(RestoreMachineId),
    Unknown,
    ThisComputer,
}

impl RestoreRunContext {
    pub fn new(
        run_id: RestoreRunId,
        plan_digest: RestorePlanDigest,
        document_digest: RestoreDocumentDigest,
        source_machine: Option<RestoreMachineId>,
        target_machine: RestoreMachineId,
        module_prefixes: RestoreModulePrefixes,
    ) -> Result<Self, RestoreContextError> {
        if source_machine
            .as_ref()
            .is_some_and(|id| id.0 == target_machine.0)
        {
            return Err(RestoreContextError::SameMachine);
        }
        Ok(Self::bind(
            run_id,
            plan_digest,
            document_digest,
            source_machine.map_or(Source::Unknown, Source::Another),
            target_machine,
            module_prefixes,
        ))
    }

    /// The caller must verify that the backup was made on this machine.
    pub fn for_this_computer(
        run_id: RestoreRunId,
        plan_digest: RestorePlanDigest,
        document_digest: RestoreDocumentDigest,
        machine: RestoreMachineId,
        module_prefixes: RestoreModulePrefixes,
    ) -> Self {
        Self::bind(
            run_id,
            plan_digest,
            document_digest,
            Source::ThisComputer,
            machine,
            module_prefixes,
        )
    }

    fn bind(
        run_id: RestoreRunId,
        plan_digest: RestorePlanDigest,
        document_digest: RestoreDocumentDigest,
        source: Source,
        target_machine: RestoreMachineId,
        module_prefixes: RestoreModulePrefixes,
    ) -> Self {
        let mut hash = Sha256::new();
        hash_field(&mut hash, RECEIPT_BINDING_DOMAIN);
        hash_field(&mut hash, run_id.0.expose().as_bytes());
        hash_field(&mut hash, plan_digest.0.expose());
        hash_field(&mut hash, document_digest.0.expose());
        // Keep the existing framing: an empty source means unknown, and an equal
        // pair could not have been written for a restore from another computer.
        let source_id = match &source {
            Source::Another(id) => id.0.expose().as_str(),
            Source::Unknown => "",
            Source::ThisComputer => target_machine.0.expose(),
        };
        hash_field(&mut hash, source_id.as_bytes());
        hash_field(&mut hash, target_machine.0.expose().as_bytes());

        // Lengths separate adjacent fields. Counts separate each module's prefix list
        // from the next module, since a valid module id can also be a valid prefix.
        hash_count(&mut hash, module_prefixes.0.len());
        for module in &module_prefixes.0 {
            hash_field(&mut hash, module.owner.as_str().as_bytes());
            hash_count(&mut hash, module.prefixes.len());
            for prefix in &module.prefixes {
                hash_field(&mut hash, prefix.expose().as_bytes());
            }
        }

        Self {
            run_id,
            plan_digest,
            module_prefixes,
            binding: Secret::new(hash.finalize().into()),
            this_computer: matches!(source, Source::ThisComputer).then_some(target_machine),
        }
    }

    pub(crate) fn this_computer_machine_id(&self) -> Option<&str> {
        self.this_computer.as_ref().map(|id| id.0.expose().as_str())
    }

    pub(crate) fn restore_run_id(&self) -> &str {
        self.run_id.0.expose()
    }

    pub(crate) fn receipt_binding(&self) -> &[u8; 32] {
        self.binding.expose()
    }

    /// A skip applies to the confirmed plan, even if the run prepares another handoff.
    /// The run ID is checked separately by the receipt's primary key.
    pub(crate) fn skip_binding(&self) -> &[u8; 32] {
        self.plan_digest.0.expose()
    }

    fn module(&self, module_id: &str) -> Option<&ModulePrefixes> {
        let modules = &self.module_prefixes.0;
        let index = modules
            .binary_search_by(|module| module.owner.as_str().cmp(module_id))
            .ok()?;
        Some(&modules[index])
    }

    // Receipts omit the name. A module can still be ruled out if none of its
    // approved prefixes could fit a name stored by the vault.
    pub(super) fn allows_module_detail(&self, module_id: &str) -> bool {
        use crate::store::module_secrets::MODULE_SECRET_MAX_NAME_BYTES;
        self.module(module_id).is_some_and(|module| {
            module
                .prefixes
                .iter()
                .any(|prefix| prefix.expose().len() <= MODULE_SECRET_MAX_NAME_BYTES)
        })
    }

    #[allow(dead_code)] // Used by the source module-item visitor.
    pub(crate) fn allows_module_item(&self, module_id: &str, name: &str) -> bool {
        use crate::store::module_secrets::MODULE_SECRET_MAX_NAME_BYTES;
        self.module(module_id).is_some_and(|module| {
            module.prefixes.iter().any(|prefix| {
                let prefix = prefix.expose().as_bytes();
                prefix.len() <= MODULE_SECRET_MAX_NAME_BYTES && name.as_bytes().starts_with(prefix)
            })
        })
    }
}

fn hash_count(hash: &mut Sha256, count: usize) {
    let count = u32::try_from(count).expect("validated restore context fits a 32-bit count");
    hash.update(count.to_be_bytes());
}

fn hash_field(hash: &mut Sha256, field: &[u8]) {
    hash_count(hash, field.len());
    hash.update(field);
}

#[cfg(test)]
#[path = "restore_context_tests.rs"]
mod tests;
