//! Provenance and the wall clock for local grant installation.

#[derive(Clone, Copy)]
pub(super) enum GrantProvenance {
    Card,
    Operator,
    BuiltInDefault,
    LegacyUnproved,
}

impl GrantProvenance {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Operator => "operator",
            Self::BuiltInDefault => "built_in_default",
            Self::LegacyUnproved => "legacy_unproved",
        }
    }
}

/// Sample only inside the fenced write that can install the grant. Approval and
/// fleet record paths with an injected transaction clock use that sample instead.
pub(super) fn grant_install_ms() -> i64 {
    #[cfg(test)]
    if let Some(clock) = TEST_CLOCK.take() {
        return clock();
    }
    super::now_ms()
}

#[cfg(test)]
thread_local! {
    static TEST_CLOCK: std::cell::RefCell<Option<Box<dyn FnOnce() -> i64>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn with_install_clock<T>(
    clock: impl FnOnce() -> i64 + 'static,
    f: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_CLOCK.take();
        }
    }

    assert!(TEST_CLOCK.replace(Some(Box::new(clock))).is_none());
    let _reset = Reset;
    let result = f();
    assert!(TEST_CLOCK.take().is_none(), "install clock was not sampled");
    result
}

#[cfg(test)]
pub(in crate::store) fn writer_clock(path: &std::path::Path, sampled: i64) -> impl FnOnce() -> i64 {
    let mut probe = rusqlite::Connection::open(path).unwrap();
    probe.busy_timeout(std::time::Duration::ZERO).unwrap();
    // No other fixture thread writes to this database. The probe must find the
    // installer's transaction holding the write lock at the instant it samples.
    move || {
        let error = probe
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .err();
        assert_eq!(
            error.and_then(|e| e.sqlite_error_code()),
            Some(rusqlite::ErrorCode::DatabaseBusy),
            "grant clock sampled outside the installing write"
        );
        sampled
    }
}

#[cfg(test)]
#[path = "store_grant_provenance_tests.rs"]
mod tests;
