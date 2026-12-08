use std::sync::{LockResult, Mutex, MutexGuard};

/// Serializes a recovery key change with reads that emit recovery material and
/// append an audit row. Acquire it only inside a blocking task.
#[derive(Default)]
pub(crate) struct RecoveryChangeLock {
    mutex: Mutex<()>,
    #[cfg(test)]
    pub(crate) before_derived_key: Option<Box<dyn Fn() + Send + Sync>>,
}

impl RecoveryChangeLock {
    pub(crate) fn lock(&self) -> LockResult<MutexGuard<'_, ()>> {
        self.mutex.lock()
    }
}
