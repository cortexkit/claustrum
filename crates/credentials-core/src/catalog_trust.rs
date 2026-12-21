//! Whether billing data saved from Model Catalog may be used right now.
//!
//! Model Catalog can withdraw data it already served. It writes the current trust
//! period to a file, so every reader checks that file before using the saved copy.
//! An older Model Catalog writes no file; its data is used only after it has answered
//! `catalog.status` without a trust period.

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use fusiform_protocol::{
    catalog_trust_path, read_catalog_trust, CatalogTrust, CatalogTrustState, CatalogUse,
};

/// How long one successful check of the trust file may serve later readers.
const CATALOG_TRUST_CHECK_LIMIT: Duration = Duration::from_secs(1);

/// What one read of the trust file found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustFile {
    Trust(CatalogTrust),
    Missing,
    /// The file exists but could not be read or understood.
    Unreadable,
}

impl TrustFile {
    /// Read the trust file beside the vault's own data directory. Blocks on file I/O.
    pub fn read(vault_dir: &Path) -> Self {
        // `parent` works on the text of a path, so a relative one is resolved first.
        let Some(data_dir) = std::path::absolute(vault_dir)
            .ok()
            .and_then(|dir| dir.parent().map(Path::to_owned))
        else {
            return Self::Unreadable;
        };
        match read_catalog_trust(&catalog_trust_path(&data_dir)) {
            Ok(trust) => Self::Trust(trust),
            Err(error) if error.kind() == ErrorKind::NotFound => Self::Missing,
            Err(_) => Self::Unreadable,
        }
    }

    /// Whether the file itself permits a copy read under `held`. A missing file never
    /// does: it may only mean that Model Catalog could not write it.
    pub fn permits(&self, held: Option<&str>) -> bool {
        matches!(self, Self::Trust(trust) if trust.permits(held) == CatalogUse::Current)
    }

    pub fn withdrawn(&self) -> bool {
        matches!(self, Self::Trust(trust) if trust.state == CatalogTrustState::Withdrawn)
    }
}

/// One vault's checks of the trust file, shared by the poller and all listing readers.
#[derive(Default)]
pub struct CatalogTrustGate {
    vault_dir: OnceLock<PathBuf>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// When the newest applied read started, and its result while it may be reused.
    checked: Option<(Instant, Option<TrustFile>)>,
    /// This process has proof that Model Catalog predates trust periods.
    legacy: bool,
    /// A trust period has been seen since legacy data was last accepted.
    modern: bool,
    /// The saved copy was withdrawn and must not be used again, whatever the file says.
    withdrawn: bool,
    /// A withdrawal is the last thing Model Catalog said, so an older service may not
    /// take over. Only a verified trust period ends this.
    revoked: bool,
    /// The last trust period the file called verified.
    verified_id: Option<String>,
    /// The trust period that the last withdrawal ended, if this process saw it.
    withdrawn_id: Option<String>,
    /// Counts withdrawals. Seeing the same one again does not add to it.
    withdrawals: u64,
    /// The value of `withdrawals` that the store last recorded.
    recorded: u64,
    /// Changes whenever a reply already in flight must no longer be saved.
    generation: u64,
}

impl State {
    fn note_trust_period(&mut self) -> bool {
        let changed = !self.modern || self.legacy;
        self.modern = true;
        self.legacy = false;
        self.generation += u64::from(changed);
        changed
    }

    fn withdraw(&mut self) {
        self.note_trust_period();
        if !(self.withdrawn && self.revoked) {
            self.withdrawals += 1;
            self.withdrawn_id = self.verified_id.clone();
        }
        self.withdrawn = true;
        self.revoked = true;
        self.generation += 1;
        // A cached result from before the withdrawal must not outlive it.
        if let Some((_, result)) = &mut self.checked {
            *result = None;
        }
    }
}

/// A withdrawal that the stored row does not show yet.
pub(crate) struct UnrecordedWithdrawal {
    number: u64,
    /// The trust period that ended, if known.
    pub(crate) trust_id: Option<String>,
    /// False if a verified trust period has followed since. The old copy must still go,
    /// but the withdrawal itself is over.
    pub(crate) in_force: bool,
}

fn reusable(started: Instant, now: Instant) -> bool {
    now.saturating_duration_since(started) <= CATALOG_TRUST_CHECK_LIMIT
}

impl CatalogTrustGate {
    /// Name the vault's data directory. Until then the file counts as missing.
    pub fn set_vault_dir(&self, vault_dir: &Path) {
        let _ = self.vault_dir.set(vault_dir.to_owned());
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read the file now, whatever is cached, and return the generation that a reply
    /// requested after this read belongs to. Blocks on file I/O. A withdrawal found here
    /// is only remembered in memory; `EncryptedStore::recheck_catalog_trust` also stores it.
    pub fn recheck(&self) -> (TrustFile, u64) {
        loop {
            // The age counts from before the read, so a slow read can't extend it.
            let started = Instant::now();
            let file = self
                .vault_dir
                .get()
                .map_or(TrustFile::Missing, |dir| TrustFile::read(dir));
            let mut state = self.state();
            if state.checked.as_ref().is_some_and(|(at, _)| *at > started) {
                // Another reader started later and has already applied its result.
                continue;
            }
            if file != TrustFile::Missing {
                // Only a Model Catalog with trust periods writes the file at all.
                state.note_trust_period();
            }
            match &file {
                TrustFile::Trust(trust) if trust.state == CatalogTrustState::Verified => {
                    // A file that still names the withdrawn period may be out of date.
                    if state.withdrawn_id.as_ref() != Some(&trust.id) {
                        state.revoked = false;
                    }
                    state.verified_id = Some(trust.id.clone());
                }
                file if file.withdrawn() => state.withdraw(),
                _ => {}
            }
            let reuse = !file.withdrawn() && file != TrustFile::Unreadable;
            state.checked = Some((started, reuse.then(|| file.clone())));
            return (file, state.generation);
        }
    }

    fn current(&self) -> TrustFile {
        if let Some((started, Some(file))) = &self.state().checked {
            if reusable(*started, Instant::now()) {
                return file.clone();
            }
        }
        self.recheck().0
    }

    /// Whether a saved copy read under `held` may be used now. May block on file I/O,
    /// so call it without the store's lock and off the async runtime.
    pub(crate) fn permits(&self, held: Option<&str>) -> bool {
        let file = self.current();
        let state = self.state();
        !state.withdrawn
            && match file {
                TrustFile::Missing => held.is_none() && state.legacy,
                file => file.permits(held),
            }
    }

    /// Whether prices must be read again even if the saved copy looks current: after a
    /// withdrawal, and after a downgrade to a Model Catalog without trust periods.
    pub fn needs_fresh_prices(&self, held: Option<&str>) -> bool {
        let state = self.state();
        state.withdrawn || (held.is_none() && state.modern)
    }

    /// Record a trust period reported by a reply, and whether that reply says it is
    /// verified, which ends a withdrawal. Returns whether this ended legacy use.
    pub fn note_trust_period(&self, verified: bool) -> bool {
        let mut state = self.state();
        if verified {
            state.revoked = false;
            state.withdrawn_id = None;
        }
        state.note_trust_period()
    }

    /// Whether Model Catalog's last word was a withdrawal, as far as this process saw.
    pub fn revoked(&self) -> bool {
        self.state().revoked
    }

    /// Accept that Model Catalog predates trust periods: it answered `catalog.status`
    /// without one while the file was missing. Refused once a trust period has been
    /// seen, until prices are read again. Returns whether legacy use started.
    pub fn accept_legacy_service(&self, generation: u64) -> bool {
        let mut state = self.state();
        let start = state.generation == generation && !state.modern && !state.legacy;
        state.legacy |= start;
        start
    }

    pub fn generation(&self) -> u64 {
        self.state().generation
    }

    pub(crate) fn withdraw(&self) {
        self.state().withdraw();
    }

    pub(crate) fn unrecorded_withdrawal(&self) -> Option<UnrecordedWithdrawal> {
        let state = self.state();
        (state.withdrawn && state.recorded != state.withdrawals).then(|| UnrecordedWithdrawal {
            number: state.withdrawals,
            trust_id: state.withdrawn_id.clone(),
            in_force: state.revoked,
        })
    }

    pub(crate) fn withdrawal_recorded(&self, withdrawal: &UnrecordedWithdrawal) {
        self.state().recorded = withdrawal.number;
    }

    /// The copy saved for `generation` is now the stored one. Returns whether that
    /// made a withheld copy usable after the write already woke its readers.
    pub(crate) fn accept_saved_copy(&self, held: Option<&str>, generation: u64) -> bool {
        let mut state = self.state();
        if state.generation != generation {
            return false;
        }
        let withheld = state.withdrawn || (held.is_none() && !state.legacy);
        state.withdrawn = false;
        if held.is_some() {
            state.revoked = false;
            state.withdrawn_id = None;
        } else {
            // Only a Model Catalog without trust periods sends prices without an id.
            state.legacy = true;
            state.modern = false;
        }
        withheld
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "123456789abcdef0123456789abcdef0";

    struct Vault {
        root: TestTempDir,
        gate: CatalogTrustGate,
    }

    impl Vault {
        fn new(name: &str) -> Self {
            let root = TestTempDir::new(name);
            std::fs::create_dir_all(root.join("fusiform")).unwrap();
            let gate = CatalogTrustGate::default();
            gate.set_vault_dir(&root.join("claustrum"));
            Self { root, gate }
        }

        fn file(&self) -> PathBuf {
            self.root.join("fusiform").join("catalog-trust.json")
        }

        fn write(&self, state: &str, id: &str, since_ms: i64) {
            let body = serde_json::json!({
                "format":"cortexkit-catalog-trust/v1", "state":state, "id":id,
                "since_ms":since_ms, "key_list_seq":0, "reason":"",
            });
            std::fs::write(self.file(), body.to_string()).unwrap();
        }
    }

    #[test]
    fn a_trust_check_is_reused_for_one_second_and_no_longer() {
        let started = Instant::now();
        assert!(reusable(started, started + CATALOG_TRUST_CHECK_LIMIT));
        assert!(!reusable(
            started,
            started + CATALOG_TRUST_CHECK_LIMIT + Duration::from_nanos(1)
        ));

        let vault = Vault::new("catalog-trust-cache");
        vault.write("verified", ID, 5);
        assert!(vault.gate.permits(Some(ID)));
        vault.write("verified", OTHER, 6);
        // A start time in the future keeps the check reusable however slow the test is.
        let future = Instant::now() + Duration::from_secs(600);
        vault.gate.state().checked.as_mut().unwrap().0 = future;
        assert!(vault.gate.permits(Some(ID)));
        let expired = Instant::now()
            .checked_sub(CATALOG_TRUST_CHECK_LIMIT + Duration::from_millis(1))
            .unwrap();
        vault.gate.state().checked.as_mut().unwrap().0 = expired;
        assert!(!vault.gate.permits(Some(ID)));
        assert!(vault.gate.permits(Some(OTHER)));
    }

    #[test]
    fn refusals_are_never_reused() {
        let vault = Vault::new("catalog-trust-refusal");
        std::fs::write(vault.file(), "{").unwrap();
        assert!(!vault.gate.permits(Some(ID)));
        vault.write("verified", ID, 5);
        assert!(vault.gate.permits(Some(ID)));
    }

    #[test]
    fn a_withdrawn_copy_stays_unusable_until_a_new_one_is_saved() {
        let vault = Vault::new("catalog-trust-withdrawn");
        vault.write("verified", ID, 5);
        let (_, before) = vault.gate.recheck();
        vault.write("withdrawn", OTHER, 6);
        vault.gate.recheck();
        // A restored backup can name the old trust period again.
        vault.write("verified", ID, 5);
        let (_, after) = vault.gate.recheck();
        assert!(!vault.gate.permits(Some(ID)));
        assert!(!vault.gate.accept_saved_copy(Some(ID), before));
        assert!(!vault.gate.permits(Some(ID)));
        assert!(vault.gate.accept_saved_copy(Some(ID), after));
        assert!(vault.gate.permits(Some(ID)));
    }

    #[test]
    fn a_missing_file_permits_only_a_proven_older_service() {
        let vault = Vault::new("catalog-trust-legacy");
        assert!(!vault.gate.permits(None));
        let (_, generation) = vault.gate.recheck();
        assert!(vault.gate.accept_legacy_service(generation));
        assert!(vault.gate.permits(None));
        assert!(!vault.gate.permits(Some(ID)));

        vault.write("verified", ID, 0);
        vault.gate.recheck();
        assert!(
            vault.gate.permits(None),
            "the initial rollout keeps old copies"
        );
        std::fs::remove_file(vault.file()).unwrap();
        let (_, generation) = vault.gate.recheck();
        assert!(!vault.gate.accept_legacy_service(generation));
        assert!(!vault.gate.permits(None));
        assert!(vault.gate.needs_fresh_prices(None));
        assert!(vault.gate.accept_saved_copy(None, generation));
        assert!(vault.gate.permits(None));
    }
}
