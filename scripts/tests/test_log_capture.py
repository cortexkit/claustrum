"""Tests read the vault's log only through `CapturedLogs`.

A subscriber that a test installs by itself can miss lines: `tracing` may already have
switched a statement off for the whole process because another test's thread reached it
first. A test that looks for a secret in the log then passes without having looked.
`crates/credentials-core/src/test_support/log_capture.rs` prevents that.
"""
from pathlib import Path
import re
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = "crates/credentials-core/src/test_support/log_capture.rs"
# The daemon hands the subscriber of a task on to its blocking threads.
ALLOWED = {
    (
        "crates/claustrum-daemon/src/lib.rs",
        "tracing::dispatcher::with_default(&dispatch, || span.in_scope(task))",
    ),
}
OWN_CAPTURE = re.compile(
    r"\bimpl\b[^{;]*\bSubscriber\s+for\b"
    r"|\bDispatch::new\("
    r"|\bset_default\("
    r"|\bset_global_default\("
    r"|\bwith_default\("
    r"|\bwith_subscriber\("
    r"|\brebuild_interest_cache\("
)


def own_captures(root):
    """Each `path:line` under `crates` that listens to the log without the helper."""
    found = []
    for path in sorted((root / "crates").rglob("*.rs")):
        name = path.relative_to(root).as_posix()
        if name == HELPER:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            text = line.strip()
            if text.startswith("//") or (name, text) in ALLOWED:
                continue
            if OWN_CAPTURE.search(text):
                found.append(f"{name}:{number}: {text}")
    return found


class LogCaptureTests(unittest.TestCase):
    def test_every_test_that_reads_the_log_uses_the_helper(self):
        self.assertTrue((ROOT / HELPER).is_file(), f"{HELPER} is missing")
        self.assertEqual(
            own_captures(ROOT),
            [],
            "use credentials_core::test_support::log_capture::CapturedLogs instead",
        )

    def test_a_capture_without_the_helper_is_found(self):
        own = [
            "impl tracing::Subscriber for Logs {",
            "impl<S: Send> Subscriber for Logs<S> {",
            "let _second = tracing::Dispatch::new(Logs::default());",
            "let _logs = tracing::subscriber::set_default(logs.clone());",
            "tracing::subscriber::set_global_default(logs).unwrap();",
            "let shown = tracing::subscriber::with_default(logs.clone(), || {",
            "let task = run().with_subscriber(logs.clone());",
            "tracing::callsite::rebuild_interest_cache();",
        ]
        fine = [
            "// tracing::subscriber::set_default would miss lines",
            "let _capture = logs.on_this_thread();",
            "let task = logs.follow(run());",
        ]
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "crates/some/src/lib.rs"
            source.parent.mkdir(parents=True)
            source.write_text("\n".join(own + fine) + "\n", encoding="utf-8")
            helper = Path(temp) / HELPER
            helper.parent.mkdir(parents=True)
            helper.write_text("\n".join(own) + "\n", encoding="utf-8")
            self.assertEqual(
                own_captures(Path(temp)),
                [f"crates/some/src/lib.rs:{n}: {line}" for n, line in enumerate(own, 1)],
            )


if __name__ == "__main__":
    unittest.main()
