use super::{EncryptedStore, StoreOpError};
use crate::enrollment::mint_hex_32;

impl EncryptedStore {
    /// Mint a vault access request id independently of the caller's key, op, clock and member id.
    pub fn mint_access_request_id(&self) -> Result<String, StoreOpError> {
        mint_hex_32()
    }
}
