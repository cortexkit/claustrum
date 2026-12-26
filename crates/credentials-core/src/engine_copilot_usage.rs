use std::sync::Arc;

use super::RefreshEngine;
use crate::refresh_adapters::github_copilot::usage::{self, UsageResponse};
use crate::store::{CopilotUsageTarget, StoreOpError, UsageAttempt};

pub enum CopilotUsageError {
    Store(StoreOpError),
    RateLimited(u64),
    Provider,
}

pub struct CopilotUsageReading {
    pub response: UsageResponse,
    pub observed_at_ms: i64,
}

impl RefreshEngine {
    /// Fetch quota for an already authorized snapshot. This does not enter the
    /// renewal state machine, and only the projected reading leaves the engine.
    pub async fn copilot_usage(
        &self,
        target: CopilotUsageTarget,
    ) -> Result<CopilotUsageReading, CopilotUsageError> {
        let clock = Arc::clone(&self.clock);
        let attempt = self
            .blocking_store(move |store| store.reserve_copilot_usage(&target, || clock()))
            .await
            .map_err(CopilotUsageError::Store)?;
        let credential = match attempt {
            UsageAttempt::Reserved(credential) => credential,
            UsageAttempt::RateLimited(retry) => return Err(CopilotUsageError::RateLimited(retry)),
        };
        let response = usage::fetch(&credential, self.http.as_ref())
            .await
            .map_err(|_| CopilotUsageError::Provider)?;
        Ok(CopilotUsageReading {
            response,
            observed_at_ms: self.clock_ms(),
        })
    }
}
