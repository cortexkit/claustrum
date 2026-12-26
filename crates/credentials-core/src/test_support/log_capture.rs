//! Reads what the code under test logs.
//!
//! `tracing` asks only once whether anybody wants a log statement, when the statement is
//! first reached, and keeps the answer. While a single subscriber is alive it doesn't ask
//! that one: it asks the subscriber of the thread that got there first. When that thread
//! belongs to another test, which listens to nothing, the statement stays off for every
//! thread, and a test that looks for a secret in the log finds none because it saw nothing.
//! [`CapturedLogs`] keeps two more subscribers alive for as long as the process runs. They
//! keep every statement on and store nothing.
//!
//! A capture sees one thread, or one future wherever that runs. What the code logs on another
//! thread is in it only when the code hands its subscriber on, as the daemon's `blocking_task`
//! does.

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use tracing::dispatcher::{self, DefaultGuard, Dispatch};
use tracing::field::{Field, Visit};
use tracing::instrument::{WithDispatch, WithSubscriber};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::engine::RefreshEngine;
use crate::refresh_adapters::{
    fixture::FixtureTransport, registered_refresh_adapters, RefreshError,
};
use crate::store::EncryptedStore;

/// One logged event. The fields are in the order of the statement, `message` among them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    pub level: Level,
    pub target: String,
    pub module: String,
    pub fields: Vec<(String, String)>,
}

impl LogLine {
    /// The value of a field, or an empty string when the event has no such field.
    pub fn field(&self, name: &str) -> &str {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map_or("", |(_, value)| value)
    }

    pub fn message(&self) -> &str {
        self.field("message")
    }

    /// The fields as `name=value;name=value;`.
    pub fn fields_text(&self) -> String {
        fields_text(&self.fields)
    }
}

impl fmt::Display for LogLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.level, self.target, self.fields_text())
    }
}

fn fields_text(fields: &[(String, String)]) -> String {
    let mut text = String::new();
    for (name, value) in fields {
        text.push_str(&format!("{name}={value};"));
    }
    text
}

#[derive(Default)]
struct Seen {
    lines: Vec<LogLine>,
    /// The events and the fields of the spans, in the order they came.
    text: String,
}

type Watcher = dyn Fn(&LogLine) + Send + Sync;

/// The log of the code under test. Clones share the same lines.
#[derive(Clone, Default)]
pub struct CapturedLogs {
    seen: Arc<Mutex<Seen>>,
    watcher: Option<Arc<Watcher>>,
}

impl CapturedLogs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Also call `watcher` with each line, on the thread that logs it, once the line is kept.
    pub fn watched_by(watcher: impl Fn(&LogLine) + Send + Sync + 'static) -> Self {
        Self {
            watcher: Some(Arc::new(watcher)),
            ..Self::default()
        }
    }

    /// Listen to this thread until the guard is dropped.
    #[must_use = "the capture ends when the guard is dropped"]
    pub fn on_this_thread(&self) -> DefaultGuard {
        dispatcher::set_default(&self.dispatch())
    }

    /// Listen to this thread while `body` runs.
    pub fn during<T>(&self, body: impl FnOnce() -> T) -> T {
        let _guard = self.on_this_thread();
        body()
    }

    /// Listen to `future`, on whichever threads it is polled.
    pub fn follow<F: Future>(&self, future: F) -> WithDispatch<F> {
        future.with_subscriber(self.dispatch())
    }

    fn dispatch(&self) -> Dispatch {
        static KEPT_ON: OnceLock<[Dispatch; 2]> = OnceLock::new();
        KEPT_ON.get_or_init(|| [(), ()].map(|()| Dispatch::new(KeepOn)));
        // Creating a subscriber asks again about every statement that was reached before.
        Dispatch::new(Collector(self.clone()))
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn lines(&self) -> Vec<LogLine> {
        self.seen().lines.clone()
    }

    /// The lines since the last call. [`Self::text`] keeps them.
    pub fn take_lines(&self) -> Vec<LogLine> {
        std::mem::take(&mut self.seen().lines)
    }

    /// The lines that `wanted` picks.
    pub fn lines_where(&self, wanted: impl Fn(&LogLine) -> bool) -> Vec<LogLine> {
        let mut lines = self.lines();
        lines.retain(wanted);
        lines
    }

    /// The lines logged by the module whose path ends with `module`.
    pub fn lines_of(&self, module: &str) -> Vec<LogLine> {
        self.lines_where(|line| line.module.ends_with(module))
    }

    /// Everything captured, with the fields of the spans, as text.
    pub fn text(&self) -> String {
        self.seen().text.clone()
    }

    /// Check that none of `secrets` was logged. `expected` is part of a line that the code
    /// under test must have logged: without it the capture may have missed the very lines
    /// that would show a secret. A failure names a secret only by its position.
    #[track_caller]
    pub fn assert_never_logged<S: AsRef<str>>(
        &self,
        expected: &str,
        secrets: impl IntoIterator<Item = S>,
    ) {
        let text = self.text();
        assert!(
            text.contains(expected),
            "the capture doesn't have the line that must be there: {expected}"
        );
        for (index, secret) in secrets.into_iter().enumerate() {
            let secret = secret.as_ref();
            assert!(!secret.is_empty(), "text {index} to look for is empty");
            assert!(!text.contains(secret), "text {index} reached the log");
        }
    }
}

/// Let the vault log a failed refresh of the sign-in `id`. A test whose own code logs nothing
/// when it works gets a line this way, and with it the proof that the capture sees what the
/// vault logs about this sign-in. The line has the sign-in's id.
pub async fn log_a_failed_refresh(store: &Arc<EncryptedStore>, id: &str) {
    let offline = FixtureTransport::new(vec![Err(RefreshError::Transport("offline".into()))]);
    let engine = RefreshEngine::new(
        Arc::clone(store),
        registered_refresh_adapters(Default::default()),
        Arc::new(offline),
    );
    let refreshed = engine.get(id, None, true).await;
    assert!(refreshed.is_err(), "nothing was refreshed");
}

#[derive(Default)]
struct Fields(Vec<(String, String)>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push((field.name().into(), format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name().into(), value.into()));
    }
}

struct Collector(CapturedLogs);

impl Collector {
    fn keep_span(&self, fields: &Fields) {
        let text = fields_text(&fields.0);
        self.0.seen().text.push_str(&format!("{text}\n"));
    }
}

impl Subscriber for Collector {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut fields = Fields::default();
        span.record(&mut fields);
        self.keep_span(&fields);
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, values: &Record<'_>) {
        let mut fields = Fields::default();
        values.record(&mut fields);
        self.keep_span(&fields);
    }

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        let line = LogLine {
            level: *metadata.level(),
            target: metadata.target().into(),
            module: metadata.module_path().unwrap_or_default().into(),
            fields: fields.0,
        };
        {
            let mut seen = self.0.seen();
            seen.text.push_str(&format!("{line}\n"));
            seen.lines.push(line.clone());
        }
        if let Some(watcher) = &self.0.watcher {
            watcher(&line);
        }
    }

    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Wants every statement to stay on and takes none of them.
struct KeepOn;

impl Subscriber for KeepOn {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _: &Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run by itself, this test fails without the two extra subscribers.
    #[test]
    fn a_statement_that_a_thread_without_a_listener_reaches_first_is_still_captured() {
        fn statement(number: u8) {
            tracing::info!(target: "test.capture", number, "reached");
        }
        let logs = CapturedLogs::new();
        let _capture = logs.on_this_thread();
        std::thread::spawn(|| statement(1)).join().unwrap();
        statement(2);
        let lines = logs.lines_where(|line| line.target == "test.capture");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].field("number"), "2");
        assert_eq!(lines[0].message(), "reached");
    }

    #[test]
    fn a_capture_has_the_fields_of_spans_and_ends_with_its_guard() {
        let logs = CapturedLogs::new();
        logs.during(|| {
            let span = tracing::info_span!("work", who = "first", later = tracing::field::Empty);
            span.record("later", "second");
        });
        tracing::info!("after the capture");
        assert_eq!(logs.text(), "who=first;\nlater=second;\n");
        assert!(logs.lines().is_empty());
    }

    #[test]
    fn looking_for_a_secret_fails_without_the_expected_line_and_with_the_secret() {
        let checked = |logs: &CapturedLogs| {
            let logs = logs.clone();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                logs.assert_never_logged("saved", ["needle"]);
            }))
            .is_ok()
        };
        let logs = CapturedLogs::new();
        assert!(!checked(&logs), "nothing was captured");
        logs.during(|| tracing::info!("saved"));
        assert!(checked(&logs));
        logs.during(|| tracing::info!(value = "a needle", "saved"));
        assert!(!checked(&logs), "the secret was logged");
    }
}
