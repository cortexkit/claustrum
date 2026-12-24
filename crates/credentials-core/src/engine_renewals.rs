//! Which renewals are running. The vault finishes them before it stops, and status can
//! tell a running renewal from one whose new token was lost.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

#[derive(Default)]
struct State {
    closed: bool,
    running: Vec<String>,
    // Counts every start, so a reader can tell that none began between two looks.
    begun: u64,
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

impl Drop for Renewal {
    fn drop(&mut self) {
        self.renewals.0.send_modify(|state| {
            if let Some(index) = state
                .running
                .iter()
                .position(|id| *id == self.credential_id)
            {
                state.running.swap_remove(index);
            }
        });
    }
}

impl Renewals {
    /// Start a renewal, or refuse it because the vault is stopping.
    pub(super) fn begin(self: &Arc<Self>, credential_id: &str) -> Option<Renewal> {
        let begun = self.0.send_if_modified(|state| {
            if !state.closed {
                state.running.push(credential_id.to_owned());
                state.begun += 1;
            }
            !state.closed
        });
        begun.then(|| Renewal {
            renewals: Arc::clone(self),
            credential_id: credential_id.to_owned(),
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
                if state.running.iter().any(|id| id == credential_id) {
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
                *begun.borrow_mut() = renewals.begin("oauth:example");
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
}
