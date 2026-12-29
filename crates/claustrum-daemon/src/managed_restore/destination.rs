use std::fmt;

use cortexkit_store::StorageDescriptor;
use credentials_core::store::EncryptedStore;
use serde_json::Value;

/// The running vault and the identity and storage it serves.
pub(super) struct Destination<'a> {
    store: &'a EncryptedStore,
    descriptor: &'a StorageDescriptor,
    machine_id: &'a str,
    account_id: &'a str,
}

impl<'a> Destination<'a> {
    /// The caller promises that `store` was opened from `descriptor` and serves these
    /// identities. `EncryptedStore` does not expose its original descriptor.
    pub(super) fn new(
        store: &'a EncryptedStore,
        descriptor: &'a StorageDescriptor,
        machine_id: &'a str,
        account_id: &'a str,
    ) -> Self {
        Self {
            store,
            descriptor,
            machine_id,
            account_id,
        }
    }

    pub(super) fn store(&self) -> &'a EncryptedStore {
        self.store
    }

    pub(super) fn descriptor(&self) -> &'a StorageDescriptor {
        self.descriptor
    }

    pub(super) fn machine_id(&self) -> &'a str {
        self.machine_id
    }

    pub(super) fn account_id(&self) -> &'a str {
        self.account_id
    }

    pub(super) fn matches_registration(&self, registered: Option<&Value>) -> bool {
        // Compare the entire registered value, including exact path spelling.
        registered.is_some_and(|registered| {
            serde_json::to_value(self.descriptor()).is_ok_and(|actual| actual == *registered)
        })
    }
}

impl fmt::Debug for Destination<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Destination").finish_non_exhaustive()
    }
}
