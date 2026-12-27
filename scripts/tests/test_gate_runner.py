#!/usr/bin/env python3
"""Exercise real lane commands with a fake runner: no builds or bus credentials."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import gate_runtime as runtime


class RunnerOutputDecoding(unittest.TestCase):
    def test_runner_output_that_is_not_utf8_still_returns_a_verdict(self):
        # 0x97 is an em dash in Windows-1252, which Windows tools print. A strict decode
        # used to raise here and crash the driver, losing the job's verdict.
        script = ("import sys; sys.stdout.buffer.write(b'before \\x97 after'); "
                  "sys.stderr.write('" + runtime.CAPTURED_LINE + "x\\n'); sys.exit(3)")
        captured = runtime.threading.Event()
        result = runtime.run_watching_capture([sys.executable, "-c", script], captured)
        self.assertEqual(result.returncode, 3)
        self.assertIn("before", result.stdout)
        self.assertIn("after", result.stdout)
        self.assertTrue(captured.is_set())


class RunnerContracts(unittest.TestCase):
    def setUp(self):
        # The gate honours CRED_SUBCONSCIOUS_ROOT, which an operator sets when running it
        # from a worktree whose ../subconscious doesn't exist. These tests pin the default,
        # so the caller's value must not leak into them.
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("CRED_SUBCONSCIOUS_ROOT", None)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Resolved: on macOS the temp dir sits under /var, a symlink to /private/var,
        # and the worker reports resolved paths, so unresolved expectations never match.
        self.bin = Path(self.temp.name).resolve()
        bash = shutil.which("bash")
        assert bash is not None
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        REAL_BASH=bash, CALLS=str(self.bin / "calls"))
        self.executable("bash", r'''
case "$*" in
  *--lane\ preflight*) echo preflight >> "$CALLS"; exit 0;;
  *--lane\ typescript*|*--lane\ release*) echo host >> "$CALLS"; exit 0;;
esac
exec "$REAL_BASH" "$@"
''')
        self.executable("ck", r'''
echo "$*" >> "$CALLS"
case "${SCENARIO:-}" in
  200|201|202|203|204) exit "$SCENARIO";;
  empty) echo CK_GATE_DONE; exit 0;;
esac
case "$*" in
  *--platform\ windows*)
    case "${SCENARIO:-}" in
      windows-empty) echo CK_GATE_DONE; exit 0;;
      windows-floor)
        echo 'CK_GATE_ARM {"label":"Test", "seconds":1, "passed":0, "floor":1, "status":"passed"}'
        echo CK_GATE_DONE; exit 0;;
      windows-incomplete)
        echo 'CK_GATE_ARM {"label":"Test", "seconds":1, "passed":1, "floor":1, "status":"passed"}'
        exit 0;;
    esac
    if [ "${SCENARIO:-}" = windows-fail ]; then
      echo 'GATE FAILED: Fixture line endings' >&2
      exit 1
    fi
    if [ "${SCENARIO:-}" = windows-refused ]; then
      echo 'ck motor run: refused before start: Windows runner unavailable' >&2
      exit 200
    fi
    echo 'CK_GATE_ARM {"label":"Windows workspace", "seconds":1, "passed":1150, "floor":1150, "status":"passed"}'
    echo CK_GATE_DONE
    exit 0;;
esac
"$REAL_BASH" scripts/gate.sh --lane linux || exit $?
echo CK_GATE_DONE
''')
        self.executable("cargo", '''
echo "cargo $*" >> "$CALLS"
case "$*" in
  *clippy*) if [ "${SCENARIO:-}" = fail ]; then echo 'planted remote clippy failure'; exit 1; fi;;
  *test*)
    n=1644
    if [ "${SCENARIO:-}" = floor ]; then n=1; fi
    echo "test result: ok. $n passed; 0 failed; 0 ignored";;
esac
''')
        self.executable("uname", "echo Linux")
        self.executable("rustup", "echo x86_64-unknown-linux-gnu")

    def executable(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)

    def gate(self, scenario=""):
        return subprocess.run([sys.executable, "scripts/gate-driver.py"], cwd=ROOT,
                              env=dict(self.env, SCENARIO=scenario), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)

    def test_remote_failure_fails_full_gate(self):
        result = self.gate("fail")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("planted remote clippy failure", result.stdout)
        self.assertIn("GATE FAILED: Linux Rust: remote arm failed", result.stdout)

    def test_runner_unreachable_and_other_transport_codes_fail_gate(self):
        for code, meaning in runtime.RUNNER_ERRORS.items():
            with self.subTest(code=code):
                result = self.gate(str(code))
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(meaning, result.stdout)
                self.assertIn("no ck motor run: stderr line was printed", result.stdout)

    def test_runner_failure_summary_keeps_last_stderr_reason(self):
        self.executable("ck", '''
echo 'ck motor run: earlier connection warning' >&2
echo 'ck motor run: refused before start: build server disk full' >&2
echo 'ck motor run: stdout is not a runner diagnostic'
exit "$SCENARIO"
''')
        for code in runtime.RUNNER_ERRORS:
            with self.subTest(code=code):
                result = self.gate(str(code))
                self.assertNotEqual(result.returncode, 0, result.stdout)
                last = result.stdout.splitlines()[-1]
                self.assertIn(f"runner exit {code}:", last)
                self.assertIn("ck motor run: refused before start: build server disk full", last)
                self.assertNotIn("earlier connection warning", last)
                self.assertNotIn("stdout is not", last)
                self.assertIn("earlier connection warning", result.stdout)

    def test_remote_no_counts_fails_gate(self):
        result = self.gate("empty")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("remote job returned no counts", result.stdout)

    def test_remote_floor_shortfall_fails_gate(self):
        result = self.gate("floor")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("workspace unit + integration ran 1 tests, expected at least 1644", result.stdout)

    def test_linux_lane_enforces_floor_before_returning(self):
        result = subprocess.run([self.env["REAL_BASH"], "scripts/gate.sh", "--lane", "linux"],
            cwd=ROOT, env=dict(self.env, SCENARIO="floor"), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("workspace unit + integration ran 1 tests, expected at least 1644", result.stdout)

    def test_success_keeps_counts_and_uses_one_submission_per_platform(self):
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('"passed": 1644, "floor": 1644', result.stdout)
        self.assertIn("Slowest arms:", result.stdout)
        calls = (self.bin / "calls").read_text().splitlines()
        self.assertEqual(calls[0], "preflight")
        submissions = [line for line in calls if line.startswith("motor run ")]
        self.assertEqual(len(submissions), 2)
        self.assertEqual(sum("--platform windows" in line for line in submissions), 1)
        self.assertIn("Windows CI", result.stdout)
        self.assertIn("Windows job", result.stdout)
        linux = next(line for line in submissions if "--platform windows" not in line)
        windows = next(line for line in submissions if "--platform windows" in line)
        self.assertIn("--vcpus 8", linux)
        self.assertIn("--memory 12", linux)
        self.assertIn("--vcpus 4", windows)
        self.assertIn("--sibling ../subconscious", "\n".join(calls))
        self.assertTrue(any(line == "cargo build --release --locked --offline -p credentials-module --bin ck-auth" for line in calls))

    def test_windows_step_failure_names_step_and_fails_full_gate(self):
        result = self.gate("windows-fail")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("GATE FAILED: Windows CI: remote arm failed (exit 1): Fixture line endings", result.stdout)

    def test_windows_refusal_quotes_reason_and_fails_full_gate(self):
        result = self.gate("windows-refused")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Windows CI: runner exit 200:", result.stdout)
        self.assertIn("ck motor run: refused before start: Windows runner unavailable", result.stdout)

    def test_windows_counts_floors_and_completion_are_required(self):
        for scenario, message in (("windows-empty", "remote job returned no counts"),
                                  ("windows-floor", "Test ran 0 tests, expected at least 1"),
                                  ("windows-incomplete", "missing completion receipt")):
            with self.subTest(scenario=scenario):
                result = self.gate(scenario)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("Windows CI:", result.stdout)
                self.assertIn(message, result.stdout)

    def test_windows_transport_selects_native_worker_and_supervisor(self):
        # A workspace with a plain sibling directory, so the answer doesn't depend on
        # whether this checkout's own ../subconscious happens to be a symlink.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "subconscious").mkdir()
            (root / "claustrum").mkdir()
            with patch.object(runtime, "ROOT", root / "claustrum"), patch.dict(os.environ, clear=False):
                os.environ.pop("CRED_SUBCONSCIOUS_ROOT", None)
                command = runtime.remote_command("windows")
        self.assertEqual(command[command.index("--platform") + 1], "windows")
        reserved = command[command.index("--vcpus") + 1]
        self.assertEqual(command[command.index("--") + 1:],
                         ["env", "MSYS_NO_PATHCONV=1", "MSYS2_ARG_CONV_EXCL=*",
                          f"CARGO_BUILD_JOBS={reserved}",
                          "python3", "scripts/gate-remote.py", "windows", "--sibling", "../subconscious"])
        self.assertNotIn("--net", command[:command.index("--")])

    def test_windows_worktree_uses_relative_sibling_without_host_absolute_argv(self):
        sibling = "/Users/operator/Work/Projects/CortexKit/subconscious"
        workspace = Path("/Users/operator/.local/share/cortexkit/worktrees/task/repo")
        with patch.object(runtime, "ROOT", workspace), patch.dict(os.environ, CRED_SUBCONSCIOUS_ROOT=sibling):
            command = runtime.remote_command("windows")
        capture, worker = command[:command.index("--")], command[command.index("--") + 1:]
        self.assertEqual(capture[capture.index("--sibling") + 1], sibling)
        self.assertEqual(worker[worker.index("--sibling") + 1],
                         "../../../../../../Work/Projects/CortexKit/subconscious")
        self.assertFalse(any("/Users/" in argument for argument in worker), worker)
        self.assertNotIn(sibling, worker)
        self.assertEqual(worker[:3], ["env", "MSYS_NO_PATHCONV=1", "MSYS2_ARG_CONV_EXCL=*"])

    def test_windows_symlinked_sibling_is_captured_and_addressed_at_its_real_path(self):
        # The scratch folder holds links to the real repositories, so `../subconscious`
        # is a symlink there. The runner captures it at its real path; a relative path taken
        # from the link pointed at a folder the job never received.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            real = root / "Projects" / "subconscious"
            real.mkdir(parents=True)
            workspace = root / "scratch" / "claustrum"
            workspace.mkdir(parents=True)
            (root / "scratch" / "subconscious").symlink_to(real)
            with patch.object(runtime, "ROOT", workspace), patch.dict(os.environ, clear=False):
                os.environ.pop("CRED_SUBCONSCIOUS_ROOT", None)
                command = runtime.remote_command("windows")
        capture, worker = command[:command.index("--")], command[command.index("--") + 1:]
        self.assertEqual(capture[capture.index("--sibling") + 1], str(real))
        self.assertEqual(worker[worker.index("--sibling") + 1], "../../Projects/subconscious")

    def test_fast_transport_has_scope_and_no_supervisor(self):
        plan = {"crates": ["credentials-core"], "paths": ["crates/credentials-core/src/lib.rs"]}
        command = runtime.remote_command("fast", plan)
        self.assertNotIn("--sibling", command)
        # The fast gate also runs the v0.1.2 download arm when credentials-module
        # changed, so it needs network too.
        self.assertIn("--net", command[:command.index("--")])
        self.assertNotIn("--env", command)
        self.assertEqual(command[command.index("--") + 1:],
                         ["python3", "scripts/gate-remote.py", "fast", "--plan", json.dumps(plan)])

    def test_runner_inputs_use_argv_and_missing_sibling_is_clear(self):
        sibling = "../supervisor snapshot"
        with patch.dict(os.environ, CRED_SUBCONSCIOUS_ROOT=sibling):
            command = runtime.remote_command("full")
        self.assertNotIn("--env", command)
        # The v0.1.2 compatibility arm downloads its release once; runner jobs are
        # offline without --net, and that arm then fails resolving github.com.
        self.assertIn("--net", command[:command.index("--")])
        self.assertEqual(command[command.index("--") + 1:],
                         ["python3", "scripts/gate-remote.py", "full", "--sibling", sibling])
        self.assertEqual(command[command.index("--sibling") + 1], sibling)
        self.assertFalse(any("RUSTC_WRAPPER" in argument for argument in command))
        missing = self.bin / "missing supervisor"
        result = subprocess.run([sys.executable, "scripts/gate-remote.py", "full", "--sibling", str(missing)],
                                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(f"supervisor snapshot not found inside runner: {missing}", result.stdout)
        self.assertNotIn("Traceback", result.stdout)

    def test_remote_argv_reaches_workers_without_forwarded_environment(self):
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        sibling = self.bin / "supervisor snapshot"
        sibling.mkdir()
        plan = json.dumps(dict(crates=["credentials-core"], paths=["crates/credentials-core/new.rs"]))
        env = dict(os.environ, RUSTC_WRAPPER="unusable", CARGO_BUILD_RUSTC_WRAPPER="unusable",
                   CARGO_TARGET_DIR="unusable", CARGO_NET_OFFLINE="false")
        env.pop("CRED_SUBCONSCIOUS_ROOT", None)
        env.pop("CK_FAST_PLAN", None)
        env.pop("CK_WINDOWS_GATE_OFFLINE", None)
        for mode, arguments in (("full", ["--sibling", str(sibling)]), ("fast", ["--plan", plan])):
            with self.subTest(mode=mode):
                def worker(command, cwd):
                    self.assertEqual(os.environ["RUSTC_WRAPPER"], "")
                    self.assertEqual(os.environ["CARGO_BUILD_RUSTC_WRAPPER"], "")
                    self.assertNotIn("CARGO_TARGET_DIR", os.environ)
                    self.assertEqual(os.environ["CARGO_NET_OFFLINE"], "false")
                    self.assertNotIn("CK_WINDOWS_GATE_OFFLINE", os.environ)
                    if mode == "full":
                        self.assertEqual(Path(os.environ["CRED_SUBCONSCIOUS_ROOT"]), cwd.parent / "subconscious")
                    else:
                        self.assertEqual(os.environ["CK_FAST_PLAN"], plan)
                    return subprocess.CompletedProcess(command, 0)

                with patch.dict(os.environ, env, clear=True), \
                        patch.object(remote, "copy_checkout") as copy, \
                        patch.object(remote, "forget_binaries_from_another_copy"), \
                        patch.object(remote, "mark_changed_sources"), \
                        patch.object(remote, "save_source_hashes"), \
                        patch.object(remote.subprocess, "run", side_effect=worker):
                    self.assertEqual(remote.main([mode, *arguments]), 0)
                self.assertEqual(copy.call_args_list[0].args[0], ROOT)
                if mode == "full":
                    self.assertEqual(copy.call_args_list[1].args[0], sibling)

    def test_fast_gate_propagates_transport_failure_and_missing_counts(self):
        metadata = dict(packages=[dict(id="core", name="credentials-core",
                        manifest_path=str(ROOT / "crates/credentials-core/Cargo.toml"))],
                        workspace_members=["core"])
        self.executable("cargo", '''
case "$*" in
  *metadata*) echo "$METADATA";;
  *) echo "cargo stub";;
esac
''')
        self.executable("python3", '''
case "$*" in
  *unittest*) echo 'Ran 87 tests'; exit 0;;
  *--typescript-worker*) exit 0;;
esac
exec "$REAL_PYTHON" "$@"
''')
        for scenario, message in (("200", "runner unreachable"), ("empty", "no counts")):
            result = subprocess.run([sys.executable, "scripts/fast-check.py", "--base", "HEAD"],
                cwd=ROOT, env=dict(self.env, SCENARIO=scenario, METADATA=json.dumps(metadata),
                                   REAL_PYTHON=sys.executable), text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("FAST CHECK FAILED:", result.stdout)
            self.assertIn(message, result.stdout)

    def test_parent_rechecks_remote_floor_and_completion(self):
        row = dict(label="probe", seconds=1, passed=1, floor=2, status="passed")
        with self.assertRaisesRegex(RuntimeError, "expected at least 2"):
            runtime.validate_remote(0, runtime.PREFIX + json.dumps(row) + "\nCK_GATE_DONE\n")
        row["passed"] = 2
        with self.assertRaisesRegex(RuntimeError, "missing completion receipt"):
            runtime.validate_remote(0, runtime.PREFIX + json.dumps(row))

    def test_lanes_overlap_and_all_are_joined_on_failure(self):
        gate = runtime.Gate()
        import threading
        barrier = threading.Barrier(2)
        completed = []

        def job(label, command, remote=False):
            barrier.wait(timeout=5)
            completed.append(label)
            if label == "broken":
                raise RuntimeError("planted")

        with patch.object(gate, "job", job), self.assertRaisesRegex(RuntimeError, "planted"):
            gate.parallel([("broken", []), ("joined", [])])
        self.assertCountEqual(completed, ["broken", "joined"])

    def test_local_lanes_start_only_after_the_runner_captures_its_snapshot(self):
        # Local lanes write into the checkout; the runner refuses a checkout that
        # changes while it captures. So no local lane may start before the runner
        # prints its job id, which it does only once the snapshot is taken.
        stamp = ("import sys, time; open(sys.argv[1], 'w').write(repr(time.time()))")
        remote = [sys.executable, "-c",
                  "import sys, time; time.sleep(0.6); " + stamp.split('; ', 1)[1].replace('sys.argv[1]', repr(str(self.bin / 'captured')))
                  + "; print('ck motor run: job_id=x secret-file=y', file=sys.stderr, flush=True); time.sleep(0.3)"]
        local = [sys.executable, "-c", stamp, str(self.bin / "local-started")]
        gate = runtime.Gate()
        with self.assertRaises(RuntimeError):  # the stand-in runner returns no counts
            gate.parallel([("runner", remote, True), ("local lane", local)])
        captured = float((self.bin / "captured").read_text())
        started = float((self.bin / "local-started").read_text())
        self.assertGreaterEqual(started, captured)

    def test_writable_copy_preserves_dirty_content_and_history(self):
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        source = self.bin / "source"
        source.mkdir()
        subprocess.run(["git", "init", "-q", str(source)], check=True)
        def git(*args):
            return subprocess.run(["git", "-C", str(source), *args], check=True, stdout=subprocess.PIPE)
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "test")
        (source / "file").write_text("committed")
        git("add", ".")
        git("commit", "-qm", "initial")
        (source / "file").write_text("dirty")
        (source / "untracked").write_text("new")
        note = Path(".cortexkit/release-notes/v1.0.0.md")
        (source / note.parent).mkdir(parents=True)
        (source / note).write_text("`ck auth status`")
        (source / ".cortexkit/private").write_text("not a test input")
        copy = self.bin / "copy"
        # The cache lives outside the snapshot and needn't exist yet: a sibling
        # snapshot carries no writable target/ of its own.
        cache = self.bin / "cache" / "sibling-target"
        remote.copy_checkout(source, copy, cache)
        self.assertTrue(cache.is_dir())
        self.assertEqual((copy / "target").resolve(), cache.resolve())
        self.assertEqual((copy / "file").read_text(), "dirty")
        self.assertEqual((copy / "untracked").read_text(), "new")
        windows = self.bin / "windows"
        remote.copy_windows_snapshot(source, windows, cache)
        for checkout in (copy, windows):
            self.assertEqual((checkout / note).read_text(), "`ck auth status`")
            self.assertFalse((checkout / ".cortexkit/private").exists())
        self.assertTrue((copy / ".git").is_dir())
        subprocess.run(["git", "-C", str(copy), "checkout", "--", "file"], check=True)
        self.assertEqual((source / "file").read_text(), "dirty")

    def test_copy_location_is_stable_per_checkout_and_emptied(self):
        # Cached test binaries bake in the copy's CARGO_MANIFEST_DIR, so the copy must
        # sit at the same path on every run; a fresh random directory left them
        # reading fixtures from a deleted copy.
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        with patch.object(remote.tempfile, "gettempdir", return_value=str(self.bin)):
            first = remote.stable_scratch(Path("/snapshots/claustrum"))
            (first / "leftover").write_text("from the previous run")
            second = remote.stable_scratch(Path("/snapshots/claustrum"))
            other = remote.stable_scratch(Path("/snapshots/other-worktree"))
        self.assertEqual(first, second)
        self.assertFalse((second / "leftover").exists())
        self.assertNotEqual(first, other)

    def test_cache_from_another_copy_path_cleans_only_workspace_members(self):
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        target = self.bin / "target"
        target.mkdir()
        checkout = self.bin / "copy"
        calls = []

        def cargo(command, **kwargs):
            calls.append(command)
            if command[1] == "metadata":
                return subprocess.CompletedProcess(command, 0, stdout='{"packages":[{"name":"a"},{"name":"b"}]}')
            return subprocess.CompletedProcess(command, 0)

        with patch.object(remote.subprocess, "run", side_effect=cargo):
            (target / "gate-copy-path").write_text("/tmp/an-older-random-copy")
            remote.forget_binaries_from_another_copy(checkout, target)
            self.assertIn(["cargo", "clean", "-p", "a", "-p", "b"], calls)
            self.assertEqual((target / "gate-copy-path").read_text(), str(checkout))
            calls.clear()
            # Same copy path as last time: the cached binaries are valid, nothing cleaned.
            remote.forget_binaries_from_another_copy(checkout, target)
            self.assertEqual(calls, [])

    def test_unbuilt_change_remains_newer_than_cached_outputs(self):
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        checkout = self.bin / "checkout"
        target = self.bin / "cache"
        checkout.mkdir()
        target.mkdir()
        source = checkout / "lib.rs"
        old = b'pub fn value() -> u8 { 1 }\n'
        new = b'pub fn value() -> u8 { 2 }\n'
        snapshot_time = 1_600_000_000
        cached_output_time = snapshot_time + 100
        manifest = target / "gate-source-hashes.json"
        manifest.write_text(json.dumps({"lib.rs": hashlib.sha256(old).hexdigest()}))
        # Without this list everything would be stamped, whatever changed.
        (target / "gate-unproven-sources.json").write_text("[]")
        for attempt in ("aborted before compilation", "retry"):
            with self.subTest(attempt=attempt):
                source.write_bytes(new)
                os.utime(source, (snapshot_time, snapshot_time))
                remote.mark_changed_sources(checkout, target)
                self.assertGreater(source.stat().st_mtime, cached_output_time,
                                   "retry discarded source invalidation before a build consumed the change")

    def test_an_undone_change_is_rebuilt_after_a_run_that_failed(self):
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        source, sibling = self.bin / "gate", self.bin / "gate-sibling"
        (source / "src").mkdir(parents=True)
        (sibling / "docs").mkdir(parents=True)
        (sibling / "docs/push-sealed-payload.md").write_text("contract")
        fixed = 1_600_000_000
        artifact = source / "target/program"
        clock = [fixed + 1000]

        def gate(status, **files):
            """Run the gate on these sources, and return what its worker finds in the cache."""
            for path in (source / "src").iterdir():
                path.unlink()
            for name, text in files.items():
                (source / "src" / name).write_text(text)
                os.utime(source / "src" / name, (fixed, fixed))
            clock[0] += 1000
            stale = []

            def worker(command, cwd):
                # Like Cargo: build again only when a source is newer than the program.
                built = artifact.stat().st_mtime if artifact.exists() else 0
                stale.extend(path.name for path in sorted((cwd / "src").iterdir()) if path.stat().st_mtime > built)
                if stale:
                    artifact.write_text(json.dumps(files))
                    os.utime(artifact, (clock[0] + 1, clock[0] + 1))
                self.assertEqual(json.loads(artifact.read_text()), files, "the gate tested another source than its own")
                return subprocess.CompletedProcess(command, status)

            def copy(tree, destination, _target):
                shutil.copytree(tree, destination, ignore=shutil.ignore_patterns("target"))

            with patch.dict(os.environ), patch.object(remote.Path, "cwd", return_value=source), \
                    patch.object(remote, "copy_windows_snapshot", side_effect=copy), \
                    patch.object(remote, "forget_binaries_from_another_copy"), \
                    patch.object(remote.time, "time", side_effect=lambda: clock[0]), \
                    patch.object(remote.subprocess, "run", side_effect=worker):
                self.assertEqual(remote.main(["windows", "--sibling", str(sibling)]), status)
            return stale

        self.assertEqual(gate(0, lib="A", other="same"), ["lib", "other"])
        self.assertEqual(gate(0, lib="A", other="same"), [])
        self.assertEqual(gate(1, lib="B", other="same"), ["lib"])
        # Undone, and undone again after one more failure. Then the cache is proven.
        self.assertEqual(gate(1, lib="A", other="same"), ["lib"])
        self.assertEqual(gate(0, lib="A", other="same"), ["lib"])
        self.assertEqual(gate(0, lib="A", other="same"), [])
        # A file that the failed run didn't have comes back with its old time.
        self.assertEqual(gate(1, lib="C"), ["lib"])
        self.assertEqual(gate(0, lib="A", other="same"), ["lib", "other"])
        # A cache that an earlier version of this script left may hold a failed run's programs.
        (source / "target/gate-unproven-sources.json").unlink()
        self.assertEqual(gate(0, lib="A", other="same"), ["lib", "other"])

    def test_remote_hash_manifests_commit_only_after_success(self):
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        old = {"lib.rs": hashlib.sha256(b"old").hexdigest()}
        for mode in ("full", "fast", "windows"):
            with self.subTest(mode=mode):
                source = self.bin / mode
                sibling = self.bin / (mode + "-sibling")
                scratch = self.bin / (mode + "-scratch")
                source.mkdir()
                (sibling / "docs").mkdir(parents=True)
                (sibling / "docs/push-sealed-payload.md").write_text("contract")
                for tree in (source, sibling):
                    (tree / "lib.rs").write_text("new")
                    os.utime(tree / "lib.rs", (1_600_000_000, 1_600_000_000))
                targets = [source / "target"]
                if mode == "full":
                    targets.append(source / "target/gate-subconscious")
                for target in targets:
                    target.mkdir(parents=True, exist_ok=True)
                    (target / "gate-source-hashes.json").write_text(json.dumps(old))

                def fresh_scratch(_source):
                    shutil.rmtree(scratch, ignore_errors=True)
                    scratch.mkdir()
                    return scratch

                def copy(tree, destination, _target):
                    shutil.copytree(tree, destination, ignore=shutil.ignore_patterns("target"))

                def worker(command, cwd):
                    for target in targets:
                        self.assertEqual(json.loads((target / "gate-source-hashes.json").read_text()), old)
                    self.assertGreater((cwd / "lib.rs").stat().st_mtime, 1_600_000_100)
                    if outcome == "interrupt":
                        raise KeyboardInterrupt
                    assert isinstance(outcome, int)
                    return subprocess.CompletedProcess(command, outcome)

                args = [mode, "--plan", "{}"] if mode == "fast" else [mode, "--sibling", str(sibling)]
                with patch.dict(os.environ), patch.object(remote.Path, "cwd", return_value=source), \
                        patch.object(remote, "stable_scratch", side_effect=fresh_scratch), \
                        patch.object(remote, "copy_checkout", side_effect=copy), \
                        patch.object(remote, "copy_windows_snapshot", side_effect=copy), \
                        patch.object(remote, "forget_binaries_from_another_copy"), \
                        patch.object(remote.subprocess, "run", side_effect=worker):
                    for outcome in (1, "interrupt", 0):
                        if outcome == "interrupt":
                            with self.assertRaises(KeyboardInterrupt):
                                remote.main(args)
                        else:
                            self.assertEqual(remote.main(args), outcome)
                        for target in targets:
                            saved = json.loads((target / "gate-source-hashes.json").read_text())
                            expected = hashlib.sha256(b"new").hexdigest() if outcome == 0 else old["lib.rs"]
                            self.assertEqual(saved["lib.rs"], expected)

    def test_changed_sources_get_a_fresh_mtime_even_when_the_snapshot_time_is_fixed(self):
        # Build-server snapshots can stamp every file with one old time, so cargo would
        # reuse binaries built from older sources. Only content may decide.
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        target = self.bin / "target"
        target.mkdir()
        checkout = self.bin / "copy"
        (checkout / "src").mkdir(parents=True)
        (checkout / "target").mkdir()
        fixed = 1_000_000_000

        def snapshot(edited):
            for name, text in (("src/lib.rs", edited), ("README.md", "same"), ("target/out", "cache")):
                path = checkout / name
                path.write_text(text)
                os.utime(path, (fixed, fixed))

        snapshot("first")
        hashes = remote.mark_changed_sources(checkout, target)
        # The first run knows nothing yet, so every source is stamped fresh.
        self.assertGreater((checkout / "src/lib.rs").stat().st_mtime, fixed)
        # Only a successful worker command consumes the pending invalidations.
        remote.save_source_hashes(target, hashes)
        snapshot("second")
        remote.mark_changed_sources(checkout, target)
        self.assertGreater((checkout / "src/lib.rs").stat().st_mtime, fixed)
        self.assertEqual((checkout / "README.md").stat().st_mtime, fixed)
        # The build-cache tree is never hashed or touched.
        self.assertEqual((checkout / "target/out").stat().st_mtime, fixed)
        self.assertNotIn("target/out", json.loads((target / "gate-source-hashes.json").read_text()))

    def test_snapshot_clones_trust_only_each_exact_git_directory(self):
        spec = importlib.util.spec_from_file_location("gate_remote", ROOT / "scripts/gate-remote.py")
        assert spec is not None and spec.loader is not None
        remote = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(remote)
        run = subprocess.run
        config = self.bin / "gitconfig"
        config.write_text("# Global configuration must remain unchanged.\n")

        def clone_as_other_owner(command, **kwargs):
            if "clone" in command:
                source = Path(command[-2])
                # Git's own ownership test switch exercises the real refusal without
                # requiring chown or access to another user's files.
                kwargs["env"] = dict(os.environ, GIT_TEST_ASSUME_DIFFERENT_OWNER="1", GIT_CONFIG_COUNT="0")
                kwargs.update(check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                result = run(command, **kwargs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(command[:3], ["git", "-c", f"safe.directory={source / '.git'}"])
                self.assertNotIn("*", " ".join(command))
                self.assertNotIn("--global", command)
                return result
            return run(command, **kwargs)

        with patch.dict(os.environ, GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1"):
            for name in ("claustrum", "subconscious"):
                source = self.bin / name
                run(["git", "init", "-q", str(source)], check=True)
                run(["git", "-C", str(source), "config", "user.email", "test@example.invalid"], check=True)
                run(["git", "-C", str(source), "config", "user.name", "test"], check=True)
                (source / "file").write_text(name)
                run(["git", "-C", str(source), "add", "."], check=True)
                run(["git", "-C", str(source), "commit", "-qm", "initial"], check=True)
                with patch.object(remote.subprocess, "run", side_effect=clone_as_other_owner):
                    remote.copy_checkout(source, self.bin / (name + "-copy"), self.bin / (name + "-target"))
        self.assertEqual(config.read_text(), "# Global configuration must remain unchanged.\n")


if __name__ == "__main__":
    unittest.main()
