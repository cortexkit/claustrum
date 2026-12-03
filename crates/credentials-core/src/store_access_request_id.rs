use super::{EncryptedStore, StoreOpError};
use crate::enrollment::mint_hex_32;

impl EncryptedStore {
    /// Mint a vault access request id independently of the caller's key, op, clock and member id.
    pub fn mint_access_request_id(&self) -> Result<String, StoreOpError> {
        mint_hex_32()
    }

    /// The id a new access request stored under `request_key` gets. Outside test
    /// builds this is always a fresh [`Self::mint_access_request_id`]; the key never
    /// influences the id.
    pub(super) fn mint_access_request_id_for(
        &self,
        request_key: &str,
    ) -> Result<String, StoreOpError> {
        match fixed_access_request_id(request_key) {
            Some(id) => Ok(id),
            None => self.mint_access_request_id(),
        }
    }
}

/// Test-only fixed ids for access requests, looked up by request key.
///
/// The published access-approval samples are recorded from the real handlers and
/// compared byte for byte. The request id is inside the statement bytes, their
/// SHA-256, the envelope and its signature, so a random id would change every
/// recorded byte on each run. A sample registers the id it wants for its own unique
/// request key; every other key, and so every other test running in parallel, still
/// gets a random id. Release builds never enable `test-support`, so this table and
/// its registration function do not exist there.
#[cfg(any(test, feature = "test-support"))]
static FIXED_ACCESS_REQUEST_IDS: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(any(test, feature = "test-support"))]
fn fixed_access_request_id(request_key: &str) -> Option<String> {
    FIXED_ACCESS_REQUEST_IDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(key, _)| key == request_key)
        .map(|(_, id)| id.clone())
}

#[cfg(not(any(test, feature = "test-support")))]
fn fixed_access_request_id(_: &str) -> Option<String> {
    None
}

#[cfg(any(test, feature = "test-support"))]
impl EncryptedStore {
    /// Make every access request stored under `request_key`, in any store, get
    /// `request_id` instead of a random id (see [`FIXED_ACCESS_REQUEST_IDS`]). Use a
    /// key no other test sends.
    pub fn fix_access_request_id_for_test(request_key: &str, request_id: &str) {
        let mut ids = FIXED_ACCESS_REQUEST_IDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ids.retain(|(key, _)| key != request_key);
        ids.push((request_key.to_owned(), request_id.to_owned()));
    }
}
