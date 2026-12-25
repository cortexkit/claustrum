//! Signing-key reads and blocking store calls shared by the hub workers.

use std::sync::Arc;

use credentials_core::{
    fleet::RECORD_KEY_ID,
    record::{CredentialKind, RecordState, VaultRecord},
    signing::public_key_ed25519,
    store::{EncryptedStore, StoreOpError},
};

pub(super) struct SigningKey {
    pub(super) record: VaultRecord,
}

#[derive(Default)]
pub(super) struct SigningKeyCache {
    key: Option<(String, Arc<SigningKey>)>,
    #[cfg(test)]
    pub(super) opens: usize,
}

impl SigningKeyCache {
    pub(super) fn read(
        &mut self,
        store: &EncryptedStore,
    ) -> Result<Option<Arc<SigningKey>>, StoreOpError> {
        let meta = match store.meta(RECORD_KEY_ID) {
            Ok(meta) if meta.state == RecordState::Active => meta,
            Ok(_) | Err(StoreOpError::NotFound) => {
                self.key = None;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let Some(incarnation) = meta.incarnation else {
            self.key = None;
            return Ok(None);
        };
        if let Some((cached_incarnation, key)) = &self.key {
            if *cached_incarnation == incarnation
                && key.record.record_version == meta.record_version
            {
                return Ok(Some(Arc::clone(key)));
            }
        }
        self.key = None;
        #[cfg(test)]
        {
            self.opens += 1;
        }
        let record = match store.get_snapshot(RECORD_KEY_ID, &incarnation) {
            Ok(read) if read.record.kind == CredentialKind::SigningKey => read.record,
            Ok(_)
            | Err(StoreOpError::NotFound | StoreOpError::NeedsReauth | StoreOpError::Quarantined) => {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        public_key_ed25519(pem(&record)?)
            .map_err(|_| StoreOpError::Encode("hub manifest signing key".into()))?;
        let key = Arc::new(SigningKey { record });
        self.key = Some((incarnation, Arc::clone(&key)));
        Ok(Some(key))
    }
}

pub(super) fn pem(key: &VaultRecord) -> Result<&str, StoreOpError> {
    std::str::from_utf8(key.payload.expose())
        .map_err(|_| StoreOpError::Encode("hub manifest signing key".into()))
}

pub(super) async fn store_work<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StoreOpError> + Send + 'static,
) -> Result<T, StoreOpError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| StoreOpError::Store("hub manifest store job stopped".into()))?
}
