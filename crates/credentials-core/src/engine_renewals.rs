//! Which renewals are running. The vault finishes them before it stops, and status can
//! tell a running renewal from one whose new token was lost. A read can tell a renewal
//! that started early, while the old token still had minutes left.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::record::VaultRecord;

/// How early a token served to another computer is renewed: when less than this is left
/// of it, and the vault stored it at least [`EARLY_RENEWAL_MIN_AGE_MS`] ago.
///
/// The next question of that computer can come almost 600 seconds later. It keeps a token
/// for up to 300 seconds, so a program that reads every five minutes can get the kept token
/// once more a moment before that, and only its read after that asks here. The question then
/// is for a token that lives 62.5 seconds longer than the program wants, and some programs
/// want 120 seconds. So a token that is served without a renewal must have at least
/// 600 + 62.5 + 120 = 782.5 seconds left, or the next question has to wait for the provider.
pub const EARLY_RENEWAL_LIMIT_MS: i64 = 900_000;

/// How long ago the vault must have stored a token before it renews it early. It bounds how
/// often a login is renewed when many computers ask for it.
///
/// The value must be small, because a token that lives 15 minutes always ends inside
/// [`EARLY_RENEWAL_LIMIT_MS`]. One that is too young for a renewal at one question must
/// still have the 182.5 seconds above left at the next one, 600 seconds later. For a token
/// that lives 900 seconds this allows an age of up to 117.5 seconds.
pub const EARLY_RENEWAL_MIN_AGE_MS: i64 = 60_000;

/// Whether the token of a login that the vault can renew ends inside
/// [`EARLY_RENEWAL_LIMIT_MS`].
pub(super) fn ends_soon(record: &VaultRecord, now_ms: i64) -> bool {
    record
        .oauth
        .as_ref()
        .and_then(|oauth| oauth.expires_at_ms)
        .is_some_and(|at| at.saturating_sub(now_ms) < EARLY_RENEWAL_LIMIT_MS)
}

/// Whether a record written `age_ms` ago is old enough to be renewed early. A negative
/// age, after the clock was set back, is not: the renewal at the token's end still comes.
pub(super) fn old_enough(age_ms: i64) -> bool {
    age_ms >= EARLY_RENEWAL_MIN_AGE_MS
}

/// The stored row a renewal started from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RenewedRow {
    pub(super) incarnation: String,
    pub(super) version: u64,
}

struct Running {
    credential_id: String,
    // Set when the renewal started early.
    early_from: Option<RenewedRow>,
}

#[derive(Default)]
struct State {
    closed: bool,
    running: Vec<Running>,
    // Counts every start, so a reader can tell that none began between two looks.
    begun: u64,
    // Logins with an early renewal under way, including one still waiting for the lock.
    early: HashSet<String>,
}

pub(super) struct Renewals(watch::Sender<State>);

impl Default for Renewals {
    fn default() -> Self {
        Self(watch::Sender::new(State::default()))
    }
}

/// One running renewal. Dropping it marks the end.
pub(super) struct Renewal {
    renewals: Arc<Renewals>,
    credential_id: String,
}

/// The right to renew one login early. Dropping it lets another early renewal start.
pub(super) struct EarlyClaim {
    renewals: Arc<Renewals>,
    credential_id: String,
}

impl Drop for EarlyClaim {
    fn drop(&mut self) {
        self.renewals.0.send_modify(|state| {
            state.early.remove(&self.credential_id);
        });
    }
}

impl Drop for Renewal {
    fn drop(&mut self) {
        self.renewals.0.send_modify(|state| {
            if let Some(index) = state
                .running
                .iter()
                .position(|running| running.credential_id == self.credential_id)
            {
                state.running.swap_remove(index);
            }
        });
    }
}

impl Renewals {
    /// Start a renewal, or refuse it because the vault is stopping. `early_from` names the
    /// stored row when the renewal starts early.
    pub(super) fn begin(
        self: &Arc<Self>,
        credential_id: &str,
        early_from: Option<RenewedRow>,
    ) -> Option<Renewal> {
        let begun = self.0.send_if_modified(|state| {
            if !state.closed {
                state.running.push(Running {
                    credential_id: credential_id.to_owned(),
                    early_from,
                });
                state.begun += 1;
            }
            !state.closed
        });
        begun.then(|| Renewal {
            renewals: Arc::clone(self),
            credential_id: credential_id.to_owned(),
        })
    }

    /// Claim the one early renewal a login may have at a time, or `None` when it has one
    /// already or the vault is stopping.
    pub(super) fn claim_early(self: &Arc<Self>, credential_id: &str) -> Option<EarlyClaim> {
        let claimed = self.0.send_if_modified(|state| {
            !state.closed && state.early.insert(credential_id.to_owned())
        });
        claimed.then(|| EarlyClaim {
            renewals: Arc::clone(self),
            credential_id: credential_id.to_owned(),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn is_claimed_early(&self, credential_id: &str) -> bool {
        self.0.borrow().early.contains(credential_id)
    }

    /// Whether an early renewal that started from exactly `row` is still running. The
    /// refresh intent on that row is then its own, not one left behind by a failure.
    pub(super) fn runs_early(&self, credential_id: &str, row: &RenewedRow) -> bool {
        self.0.borrow().running.iter().any(|running| {
            running.credential_id == credential_id && running.early_from.as_ref() == Some(row)
        })
    }

    /// Refuse new renewals and wait for the running ones. Returns how many were still
    /// running when `limit` ended.
    pub(super) async fn finish(&self, limit: Duration) -> usize {
        self.0.send_modify(|state| state.closed = true);
        let mut state = self.0.subscribe();
        let _ = tokio::time::timeout(limit, state.wait_for(|state| state.running.is_empty())).await;
        let left = self.0.borrow().running.len();
        left
    }

    /// Whether the credential has a refresh intent that no running renewal owns.
    pub(super) fn has_ownerless_intent<E>(
        &self,
        credential_id: &str,
        has_intent: impl Fn() -> Result<bool, E>,
    ) -> Result<bool, E> {
        loop {
            let begun = {
                let state = self.0.borrow();
                if state
                    .running
                    .iter()
                    .any(|running| running.credential_id == credential_id)
                {
                    return Ok(false);
                }
                state.begun
            };
            if !has_intent()? {
                return Ok(false);
            }
            // A renewal that began after the look above may own the intent just read.
            if self.0.borrow().begun == begun {
                return Ok(true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renewal_that_begins_during_the_look_owns_the_intent() {
        let renewals = Arc::new(Renewals::default());
        let begun = std::cell::RefCell::new(None);
        // The intent is there at the first look, but a renewal has just written it.
        let look = || {
            if begun.borrow().is_none() {
                *begun.borrow_mut() = renewals.begin("oauth:example", None);
            }
            Ok::<_, ()>(true)
        };
        assert_eq!(
            renewals.has_ownerless_intent("oauth:example", look),
            Ok(false)
        );
        begun.take();
        assert_eq!(
            renewals.has_ownerless_intent("oauth:example", || Ok::<_, ()>(true)),
            Ok(true)
        );
    }

    #[test]
    fn a_renewal_is_early_below_fifteen_minutes_left_and_from_one_minute_of_age() {
        let record = |expires_at_ms: Option<i64>| {
            VaultRecord::new_oauth(
                "test",
                "stub",
                crate::oauth::OAuthCredential {
                    access_token: "access".to_string().into(),
                    refresh_token: "refresh".to_string().into(),
                    expires_at_ms,
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    service_resource: None,
                    scopes: vec![],
                },
                b"access".to_vec(),
            )
        };
        let now = 1_000_000;
        assert!(ends_soon(&record(Some(now + 899_999)), now));
        assert!(!ends_soon(&record(Some(now + 900_000)), now));
        assert!(!ends_soon(&record(None), now));
        assert!(!old_enough(59_999));
        assert!(old_enough(60_000));
    }

    #[test]
    fn an_early_renewal_owns_only_the_intent_of_the_row_it_started_from() {
        let renewals = Arc::new(Renewals::default());
        let row = |incarnation: &str, version| RenewedRow {
            incarnation: incarnation.into(),
            version,
        };
        let early = renewals.begin("oauth:example", Some(row("first", 3)));
        assert!(renewals.runs_early("oauth:example", &row("first", 3)));
        // The same login after a replacement, after a removal, and another login.
        assert!(!renewals.runs_early("oauth:example", &row("first", 4)));
        assert!(!renewals.runs_early("oauth:example", &row("second", 3)));
        assert!(!renewals.runs_early("oauth:other", &row("first", 3)));
        drop(early);
        assert!(!renewals.runs_early("oauth:example", &row("first", 3)));

        let _ordinary = renewals.begin("oauth:example", None);
        assert!(!renewals.runs_early("oauth:example", &row("first", 3)));
    }
}
