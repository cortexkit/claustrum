//! Which logins aren't renewed for a while because their provider answered the last renewal
//! with 429 (too many requests), and how long the provider asked to wait. Or because the vault
//! stopped in the middle of their last renewal.
//!
//! The pauses are kept in memory only. After a restart the vault asks the provider once more,
//! but not sooner than [`UNNAMED_PAUSE_MS`] after a renewal that its own stop interrupted: a
//! vault that stops at every renewal and is started again must not flood the provider.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;

use super::{renewals::RenewedRow, RetryableRefusal};
use crate::http::MAX_RESPONSE_BODY_BYTES;
use crate::refresh_adapters::{
    BoundedHttpResponse, HttpProbeResponse, HttpResponse, HttpTransport, OAuthDiscoveryResponse,
    RefreshError,
};

/// The pause when the provider names no time, or one that is already over, and after a renewal
/// that the vault's own stop interrupted.
const UNNAMED_PAUSE_MS: i64 = 30_000;

/// The longest pause. Reads of a login whose token has ended fail until the pause is over,
/// so a provider's mistake must not keep the login unusable for days.
const MAX_RENEWAL_PAUSE_MS: i64 = 3_600_000;

fn pause_ms(retry_after_ms: Option<u64>) -> i64 {
    match retry_after_ms {
        None | Some(0) => UNNAMED_PAUSE_MS,
        Some(ms) => i64::try_from(ms)
            .unwrap_or(i64::MAX)
            .min(MAX_RENEWAL_PAUSE_MS),
    }
}

struct Pause {
    row: RenewedRow,
    from_ms: i64,
    until_ms: i64,
    /// What a read is told that has to wait.
    refusal: RetryableRefusal,
}

impl Pause {
    /// Half-open: at the end itself the login is renewed. A clock that was set back ends the
    /// pause too, or it could last as long as the clock is wrong.
    fn covers(&self, now_ms: i64) -> bool {
        (self.from_ms..self.until_ms).contains(&now_ms)
    }
}

/// At most one pause per login, for the exact stored row whose renewal was refused. A new
/// sign-in, a replacement and a deleted and recreated login all have another row.
#[derive(Default)]
pub(super) struct RateLimits(Mutex<HashMap<String, Pause>>);

impl RateLimits {
    pub(super) fn pause(
        &self,
        credential_id: &str,
        row: RenewedRow,
        now_ms: i64,
        retry_after_ms: Option<u64>,
    ) {
        let lasts_ms = pause_ms(retry_after_ms);
        self.insert(
            credential_id,
            row,
            now_ms,
            lasts_ms,
            RetryableRefusal::Status(429),
        );
    }

    /// The renewal of `row` that began at `began_ms` was interrupted by the vault's own stop.
    pub(super) fn pause_after_stop(&self, credential_id: &str, row: RenewedRow, began_ms: i64) {
        let lost = RetryableRefusal::Transport;
        self.insert(credential_id, row, began_ms, UNNAMED_PAUSE_MS, lost);
    }

    fn insert(
        &self,
        credential_id: &str,
        row: RenewedRow,
        now_ms: i64,
        lasts_ms: i64,
        refusal: RetryableRefusal,
    ) {
        let mut pauses = self.0.lock().unwrap_or_else(|p| p.into_inner());
        // Only what is over. Another login's pause can start later than `now_ms`, because
        // its renewal read the clock after this one did and took the map first.
        pauses.retain(|_, pause| now_ms < pause.until_ms);
        pauses.insert(
            credential_id.to_owned(),
            Pause {
                row,
                from_ms: now_ms,
                until_ms: now_ms.saturating_add(lasts_ms),
                refusal,
            },
        );
    }

    /// The refusal for a renewal of exactly `row` if it has to wait. A pause that is found
    /// ended is forgotten, so a clock that is set back and then right again can't bring it
    /// back.
    pub(super) fn holds_back(
        &self,
        credential_id: &str,
        row: &RenewedRow,
        now_ms: i64,
    ) -> Option<RetryableRefusal> {
        let mut pauses = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let pause = pauses
            .get(credential_id)
            .filter(|pause| pause.row == *row)?;
        let held = pause.covers(now_ms).then_some(pause.refusal);
        if held.is_none() {
            pauses.remove(credential_id);
        }
        held
    }
}

/// The transport for one renewal. It sends everything unchanged and remembers how long the
/// provider asked to wait in its last reply, because neither [`HttpResponse`] nor the errors
/// of the refresh adapters carry that.
///
/// It decides nothing: whether a reply was a rate limit is up to the adapter, which knows the
/// replies that end a login or leave open whether the refresh token was used up.
pub(super) struct RenewalHttp {
    inner: Arc<dyn HttpTransport>,
    retry_after_ms: Mutex<Option<u64>>,
}

impl RenewalHttp {
    pub(super) fn new(inner: Arc<dyn HttpTransport>) -> Self {
        Self {
            inner,
            retry_after_ms: Mutex::default(),
        }
    }

    /// The wait named by the last reply.
    pub(super) fn retry_after_ms(&self) -> Option<u64> {
        *self.last_wait()
    }

    fn last_wait(&self) -> MutexGuard<'_, Option<u64>> {
        self.retry_after_ms
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    fn remember(&self, reply: BoundedHttpResponse) -> BoundedHttpResponse {
        *self.last_wait() = reply.retry_after_ms;
        reply
    }

    /// The reply as `post` and `get` return it, with their refusal of a body that is too big.
    fn whole(&self, reply: BoundedHttpResponse) -> Result<HttpResponse, RefreshError> {
        let BoundedHttpResponse { status, body, .. } = self.remember(reply);
        let body = body.ok_or_else(|| {
            RefreshError::Transport("provider response body exceeds one MiB".into())
        })?;
        Ok(HttpResponse { status, body })
    }
}

#[async_trait]
impl HttpTransport for RenewalHttp {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        let reply = self
            .inner
            .post_bounded(url, headers, content_type, body, MAX_RESPONSE_BODY_BYTES)
            .await?;
        self.whole(reply)
    }

    async fn post_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        self.inner
            .post_bounded(url, headers, content_type, body, max)
            .await
            .map(|reply| self.remember(reply))
    }

    async fn put(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        self.inner.put(url, headers, content_type, body).await
    }

    async fn put_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        self.inner
            .put_bounded(url, headers, content_type, body, max)
            .await
            .map(|reply| self.remember(reply))
    }

    async fn patch(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        self.inner.patch(url, headers, content_type, body).await
    }

    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        let reply = self
            .inner
            .get_bounded(url, headers, MAX_RESPONSE_BODY_BYTES)
            .await?;
        self.whole(reply)
    }

    async fn get_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        self.inner
            .get_bounded(url, headers, max)
            .await
            .map(|reply| self.remember(reply))
    }

    async fn oauth_discovery(
        &self,
        url: &str,
        probe: bool,
    ) -> Result<OAuthDiscoveryResponse, RefreshError> {
        self.inner.oauth_discovery(url, probe).await
    }

    async fn probe_get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        response_header: Option<&str>,
    ) -> Result<HttpProbeResponse, RefreshError> {
        self.inner.probe_get(url, headers, response_header).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl RateLimits {
        fn is_held(&self, credential_id: &str, row: &RenewedRow, now_ms: i64) -> bool {
            self.holds_back(credential_id, row, now_ms).is_some()
        }
    }

    const LOGIN: &str = "oauth:example";
    const NOW: i64 = 1_000_000;

    fn row(incarnation: &str, version: u64) -> RenewedRow {
        RenewedRow {
            incarnation: incarnation.into(),
            version,
        }
    }

    #[test]
    fn a_renewal_pause_lasts_as_long_as_the_provider_asks_but_at_most_one_hour() {
        let hour = 3_600_000;
        for (named, lasts_ms) in [
            (None, 30_000),
            (Some(0), 30_000),
            (Some(1), 1),
            (Some(37_000), 37_000),
            (Some(hour - 1), 3_599_999),
            (Some(hour), 3_600_000),
            (Some(hour + 1), 3_600_000),
            (Some(u64::MAX), 3_600_000),
        ] {
            let limits = RateLimits::default();
            limits.pause(LOGIN, row("first", 3), NOW, named);
            let held = |at_ms| limits.is_held(LOGIN, &row("first", 3), at_ms);
            assert!(held(NOW), "{named:?}");
            assert!(held(NOW + lasts_ms - 1), "{named:?}");
            assert!(!held(NOW + lasts_ms), "{named:?}");
        }
    }

    #[test]
    fn a_renewal_pause_that_a_clock_set_back_has_ended_does_not_come_back() {
        let limits = RateLimits::default();
        limits.pause(LOGIN, row("first", 3), NOW, None);
        assert!(!limits.is_held(LOGIN, &row("first", 3), NOW - 1));
        assert!(!limits.is_held(LOGIN, &row("first", 3), NOW));
    }

    /// Two logins are refused at almost the same time. The one that read the clock first
    /// comes to the map last.
    #[test]
    fn a_renewal_pause_does_not_end_one_that_another_login_began_a_moment_later() {
        let limits = RateLimits::default();
        limits.pause("oauth:other", row("other", 1), NOW + 1, None);
        limits.pause(LOGIN, row("first", 3), NOW, None);
        assert!(limits.is_held("oauth:other", &row("other", 1), NOW + 2));
        assert!(limits.is_held(LOGIN, &row("first", 3), NOW + 2));
    }

    #[test]
    fn a_renewal_pause_belongs_to_one_stored_row_and_is_dropped_when_it_is_over() {
        let limits = RateLimits::default();
        limits.pause(LOGIN, row("first", 3), NOW, Some(1_000));
        assert!(!limits.is_held(LOGIN, &row("first", 4), NOW));
        assert!(!limits.is_held(LOGIN, &row("second", 3), NOW));
        assert!(!limits.is_held("oauth:other", &row("first", 3), NOW));

        limits.pause("oauth:other", row("other", 1), NOW + 1_000, None);
        assert_eq!(limits.0.lock().unwrap().len(), 1);
    }
}
