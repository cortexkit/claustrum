//! Which renewals are running. The vault finishes them before it stops, and status can
//! tell a running renewal from one whose new token was lost. A read can tell a renewal
//! that started early, while the old token still had minutes left.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::record::VaultRecord;

/// How early a token served to another computer is renewed: when less than this is left
/// of it, and the vault stored it long enough ago (see [`EARLY_RENEWAL_MIN_AGE_MS`]).
///
/// The next question of that computer can come almost 600 seconds later. It keeps a token
/// for up to 300 seconds, so a program that reads every five minutes can get the kept token
/// once more a moment before that, and only its read after that asks here. The question then
/// is for a token that lives 62.5 seconds longer than the program wants, and a program that
/// starts long runs wants 600 seconds. So a token that is served without a renewal must have
/// at least 600 + 62.5 + 600 = 1262.5 seconds left, or the next question has to wait for the
/// provider.
pub const EARLY_RENEWAL_LIMIT_MS: i64 = 22 * 60 * 1000;

/// How long ago the vault must at least have stored a token before it renews it early. A
/// token must also have used up one part in [`EARLY_RENEWAL_LIFE_PARTS`] of its life. Both
/// bound how often a login is renewed when many computers ask for it.
pub const EARLY_RENEWAL_MIN_AGE_MS: i64 = 60_000;

/// A token that lives less than [`EARLY_RENEWAL_LIMIT_MS`] is inside that limit all its life.
/// Without a wait that grows with its life, every question of another computer could renew
/// it. With an eighth, a login is renewed early at most eight times in the life of one token,
/// however many computers ask.
///
/// The part must be small. A token that is too young for a renewal at one question must
/// still be long enough at the next one, 600 seconds later:
///
/// - One that lives 900 seconds then has at least 900 - 112.5 - 600 = 187.5 seconds left,
///   enough for a program that wants 120 seconds (182.5 with the margin).
/// - One that lives 1500 seconds has at least 1500 - 187.5 - 600 = 712.5 seconds left, enough
///   for a program that wants 600 (662.5 with the margin). With a life below 1443 seconds
///   such a program still waits sometimes.
const EARLY_RENEWAL_LIFE_PARTS: i64 = 8;

/// How long the token of a login still lives. `None` when its end isn't known.
fn left_ms(record: &VaultRecord, now_ms: i64) -> Option<i64> {
    let expires_at_ms = record.oauth.as_ref()?.expires_at_ms?;
    Some(expires_at_ms.saturating_sub(now_ms))
}

/// Whether the token of a login that the vault can renew ends inside
/// [`EARLY_RENEWAL_LIMIT_MS`].
pub(super) fn ends_soon(record: &VaultRecord, now_ms: i64) -> bool {
    left_ms(record, now_ms).is_some_and(|left_ms| left_ms < EARLY_RENEWAL_LIMIT_MS)
}

/// Whether a record written `age_ms` ago is old enough to be renewed early. A negative
/// age, after the clock was set back, is not: the renewal at the token's end still comes.
pub(super) fn old_enough(record: &VaultRecord, now_ms: i64, age_ms: i64) -> bool {
    let left_ms = left_ms(record, now_ms).unwrap_or(0).max(0);
    let life_ms = age_ms.saturating_add(left_ms);
    age_ms >= EARLY_RENEWAL_MIN_AGE_MS.max(life_ms / EARLY_RENEWAL_LIFE_PARTS)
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

    fn ending_at(expires_at_ms: Option<i64>) -> VaultRecord {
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
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec![],
            },
            b"access".to_vec(),
        )
    }

    /// The longest time between two questions of one computer, and what it asks for on top of
    /// what its program wants.
    const BETWEEN_QUESTIONS_MS: i64 = 600_000;
    const MARGIN_MS: i64 = 62_500;

    /// Whether a token that lives `life_ms` and was stored `age_ms` ago is renewed when
    /// another computer gets it.
    fn is_renewed(life_ms: i64, age_ms: i64) -> bool {
        let record = ending_at(Some(life_ms));
        ends_soon(&record, age_ms) && old_enough(&record, age_ms, age_ms)
    }

    #[test]
    fn a_renewal_is_early_below_22_minutes_left_and_from_one_minute_of_age() {
        let now = 1_000_000;
        assert!(ends_soon(&ending_at(Some(now + 1_319_999)), now));
        assert!(!ends_soon(&ending_at(Some(now + 1_320_000)), now));
        assert!(!ends_soon(&ending_at(None), now));
        let short = ending_at(Some(now + 200_000));
        assert!(!old_enough(&short, now, 59_999));
        assert!(old_enough(&short, now, 60_000));
        assert!(!old_enough(&short, now, -1));
    }

    #[test]
    fn a_token_is_renewed_early_from_an_eighth_of_its_life() {
        for (life_ms, from_ms) in [
            (300_000, 60_000),
            (900_000, 112_500),
            (1_200_000, 150_000),
            (1_500_000, 187_500),
        ] {
            assert!(!is_renewed(life_ms, from_ms - 1), "{life_ms}");
            assert!(is_renewed(life_ms, from_ms), "{life_ms}");
        }
    }

    /// The token that is served without a renewal is still good for the program's next
    /// question, whatever its age was.
    #[test]
    fn a_token_that_is_not_renewed_lasts_until_the_next_question() {
        for (life_s, wanted_ms) in [
            (900, 120_000),
            (1_200, 120_000),
            (1_500, 600_000),
            (1_800, 600_000),
            (3_600, 600_000),
            (28_800, 600_000),
        ] {
            let life_ms = life_s * 1000;
            for age_ms in (0..life_ms - wanted_ms - MARGIN_MS).step_by(500) {
                let left_at_next = life_ms - age_ms - BETWEEN_QUESTIONS_MS;
                assert!(
                    is_renewed(life_ms, age_ms) || left_at_next >= wanted_ms + MARGIN_MS,
                    "life {life_s} s, wants {wanted_ms} ms, age {age_ms} ms"
                );
            }
        }
    }

    #[test]
    fn many_computers_together_renew_a_short_login_eight_times_in_a_life_at_most() {
        for life_ms in [300_000, 600_000, 900_000, 1_200_000] {
            let (mut age_ms, mut renewals) = (0, 0);
            // One question a second, for as long as one token lives.
            for _ in 0..life_ms / 1000 {
                age_ms += 1000;
                if is_renewed(life_ms, age_ms) {
                    renewals += 1;
                    age_ms = 0;
                }
            }
            assert!((1..=8).contains(&renewals), "{life_ms}: {renewals}");
        }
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
