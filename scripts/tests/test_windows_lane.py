"""Pin the native Windows lane's shared CI entry point and command contracts."""
import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import gate_runtime as runtime


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    assert spec is not None and spec.loader is not None
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def windows_env(github, forced, shard=None, **extra):
    env = dict(os.environ, GITHUB_ACTIONS=github, CK_WINDOWS_GATE_OFFLINE=forced,
               CARGO_NET_OFFLINE="", WINDOWS_CARGO_TEST_PROGRESS="")
    env.pop("CK_WINDOWS_CI_SHARD", None)
    if shard is not None:
        env["CK_WINDOWS_CI_SHARD"] = shard
    return dict(env, **extra)


class WindowsLane(unittest.TestCase):
    def test_windows_setup_uses_installed_bun_1_versions_without_installing(self):
        setup = module("windows_setup", "scripts/windows-setup.py")
        for version in ("1.3.14", "1.4.2", "1.99.0"):
            with self.subTest(version=version):
                output = io.StringIO()
                with patch.object(setup.subprocess, "check_output", side_effect=[
                        "clippy 1.99.0\n", "rustfmt 1.99.0\n", version + "\n"]) as probe, \
                        patch.object(setup.subprocess, "run", side_effect=AssertionError("setup must not install tools")), \
                        patch("urllib.request.urlretrieve", side_effect=AssertionError("setup must not download tools")), \
                        contextlib.redirect_stdout(output):
                    setup.main()
                self.assertEqual([call.args[0] for call in probe.call_args_list], [
                    ["cargo", "clippy", "--version"], ["cargo", "fmt", "--version"], ["bun", "--version"]])
                self.assertIn(f"Bun {version} from PATH", output.getvalue())
                self.assertIn("clippy 1.99.0; rustfmt 1.99.0", output.getvalue())

    def test_windows_setup_refuses_missing_tools_or_unsupported_bun_without_installing(self):
        setup = module("windows_setup", "scripts/windows-setup.py")
        with patch.object(setup.subprocess, "run", side_effect=AssertionError("setup must not install tools")):
            with patch.object(setup.subprocess, "check_output", side_effect=FileNotFoundError("cargo absent")):
                with self.assertRaisesRegex(FileNotFoundError, "cargo absent"):
                    setup.main()
            with patch.object(setup.subprocess, "check_output", side_effect=["clippy", "rustfmt", "2.0.0"]):
                with self.assertRaisesRegex(RuntimeError, "expected Bun major version 1"):
                    setup.main()

    def test_windows_ci_and_gate_use_only_the_shared_windows_commands(self):
        workflow = module("workflow_gates", "scripts/lib/workflow-gates.py").parse_workflow(
            str(ROOT / ".github/workflows/ci.yml"))
        job = workflow["jobs"]["test"]
        # Skipped only on master, when its train has just run the same jobs; see green-run.py.
        self.assertEqual(job["if"], "${{ !cancelled() && needs.takeover.outputs.run == '' }}")
        self.assertNotIn("continue-on-error", job)
        self.assertEqual(job["strategy"]["fail-fast"], "false")
        steps = job["steps"]
        # Unknown conditions refuse here: adding a new Windows run step must not
        # silently bypass the shared lane that the local gate runs.
        conditions = {None, "runner.os == 'Windows'",
                      "runner.os == 'macOS'", "always() && runner.os == 'macOS'",
                      "matrix.checks && runner.os != 'Windows'", "matrix.tests && runner.os != 'Windows'",
                      "matrix.checks && runner.os == 'Linux'", "matrix.checks && runner.os == 'macOS'"}
        run_steps = []
        for step in steps:
            if "run" not in step:
                continue
            self.assertIn(step.get("if"), conditions, step)
            if step.get("if") in (None, "runner.os == 'Windows'"):
                run_steps.append(step)
        self.assertEqual([step["run"] for step in run_steps], [
            'exec bash scripts/ci-test-step.sh "$TEST_MINUTES" bash scripts/gate.sh --lane windows-ci'])
        self.assertEqual(run_steps[0]["if"], "runner.os == 'Windows'")
        self.assertEqual(run_steps[0]["shell"], "bash")
        self.assertNotIn("continue-on-error", run_steps[0])
        self.assertEqual(run_steps[0]["env"], {"CK_WINDOWS_CI_SHARD": "${{ matrix.tests || 'checks' }}",
                                               "TEST_MINUTES": "${{ matrix.minutes }}"})
        driver = (ROOT / "scripts/gate-driver.py").read_text()
        self.assertIn('("Windows CI", remote_command("windows"), "Windows")', driver)
        bun_step = next(step for step in steps if step.get("uses") == "oven-sh/setup-bun@v2")
        self.assertEqual(bun_step["with"]["bun-version"].partition(".")[0], "1")

    def windows_probe(self, github="false", forced="1", cache_available="1", shard=None, **extra):
        # Spy at the command boundary, not on source text: shell quoting and
        # continuations must deliver the same argv to CI and the remote runner.
        spy = 'import json,sys; print(json.dumps(sys.argv[1:]))'
        shell = '''
set -euo pipefail
source scripts/windows-ci.sh
WINDOWS_MOTOR_HAS_OFFLINE_BUN_CACHE="$TEST_BUN_CACHE"
uname() { echo MINGW64_NT; }
fail() { printf '%s\\n' "$1"; exit 1; }
run_check() { python3 -c "$SPY" check "$@"; }
windows_git_check() { python3 -c "$SPY" git-check "$@"; }
run_expect() { python3 -c "$SPY" expect "$@"; }
windows_unchecked() { python3 -c "$SPY" unchecked "$@"; }
windows_ci
'''
        return subprocess.run(["bash", "-c", shell], cwd=ROOT, text=True,
                              env=windows_env(github, forced, shard, SPY=spy, TEST_BUN_CACHE=cache_available, **extra),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def windows_rows(self, **kwargs):
        result = self.windows_probe(**kwargs)
        self.assertEqual(result.returncode, 0, result.stdout)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_windows_command_order_features_environment_and_floors(self):
        rows = self.windows_rows()
        labels = [row[2] if row[0] == "expect" else row[1] for row in rows]
        self.assertEqual(labels, [
            # Cheap refusals come first: a scan that fails after a build costs the train minutes.
            "Windows setup", "Inbound contract check", "Endpoint hosts", "File size", "Path rendering",
            "Check development binary execution names", "Design doc status claims",
            "Fixture line endings", "Threshold boundary controls", "Format check", "Outside path deps",
            "Bun install", "Bun build", "Bun typecheck", "Bun test packages",
            "Clippy", "Clippy (conformance seams)", "Windows Credential Manager round trips",
            "Windows operator filesystem workflows", "Test", "Client without transport",
            "Security-conformance suite (crash-safety seams)"])
        commands = {label: row[3:] if row[0] == "expect" else row[2:] for label, row in zip(labels, rows)}
        self.assertEqual([row[1] for row in rows if row[0] == "git-check"], ["File size", "Fixture line endings"])
        self.assertEqual(commands["Bun install"], ["bun", "install", "--frozen-lockfile", "--offline"])
        self.assertEqual(commands["Inbound contract check"], [
            "bash", "scripts/check-inbound-contracts.sh",
            os.environ.get("CRED_SUBCONSCIOUS_ROOT", "../subconscious") + "/docs/push-sealed-payload.md"])
        self.assertEqual(commands["Clippy"], ["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"])
        self.assertEqual(commands["Clippy (conformance seams)"], [
            "cargo", "clippy", "--locked", "--workspace", "--all-targets", "--features",
            "kill9-test-seam,rotate-test-seam,login-test-seam,migration-tools,import-prompt-seam,windows-runtime-test-seam",
            "--", "-D", "warnings"])
        # The full gate runs one test program after another.
        self.assertEqual(commands["Test"], ["python3", "scripts/test-parts.py", "run", "all", "--one-at-a-time"])
        self.assertEqual(commands["Windows Credential Manager round trips"], [
            "env", "CK_NATIVE_STORE_TESTS=1", "bash", "scripts/ci-test-step.sh", "10", "cargo", "test", "--locked", "--workspace",
            "--test", "native_store", "--", "--ignored", "--nocapture", "--test-threads=1"])
        self.assertEqual(commands["Windows operator filesystem workflows"], [
            "bash", "scripts/ci-test-step.sh", "10", "cargo", "test", "--locked", "--workspace", "--features",
            "credentials-module/windows-runtime-test-seam", "--test", "windows_runtime", "--", "--nocapture", "--test-threads=1"])
        bun = commands["Bun test packages"]
        self.assertEqual(bun[:4], ["env", "XDG_RUNTIME_DIR=/nonexistent",
                                   "CLAUSTRUM_SUBC_CONNECTION=/nonexistent/x.json", "timeout"])
        self.assertEqual(bun[4], "1200")
        self.assertEqual(bun[6:], ["test", "packages/client"])
        floors = {row[2]: int(row[1]) for row in rows if row[0] == "expect"}
        self.assertGreater(floors["Test"], 0)
        self.assertEqual(floors["Windows Credential Manager round trips"], 1)
        self.assertEqual(floors["Windows operator filesystem workflows"], 4)
        self.assertEqual(floors["Security-conformance suite (crash-safety seams)"], 5)

    def test_windows_ci_shards_run_every_command_once(self):
        full = self.windows_rows(github="true", forced="")
        full_test = ["expect", "1", "Test", "python3", "scripts/test-parts.py", "run", "all", "--one-at-a-time"]
        self.assertEqual(full.count(full_test), 1)
        setup = ["check", "Windows setup", "python3", "scripts/windows-setup.py"]
        ran = []
        for shard in ("checks", "rest", "module-unit", "module-integration"):
            rows = self.windows_rows(github="true", forced="", shard=shard)
            self.assertEqual(rows[0], setup)
            tests = [row for row in rows if row[2:3] == ["Test"]]
            self.assertEqual(tests, [] if shard == "checks" else [
                ["expect", "1", "Test", "python3", "scripts/test-parts.py", "run", shard]])
            ran += [row for row in rows[1:] if row not in tests]
        # The rest's last command names the packages that its tests were built with, so that
        # nothing shared is compiled again. The core's tests in it are the same.
        packages = subprocess.check_output([sys.executable, "scripts/test-parts.py", "packages", "rest"],
                                           cwd=ROOT, text=True).split()
        self.assertGreater(len(packages), 1)
        last = [packages if word == ["--workspace"] else word for word in ([w] for w in full[-1])]
        expected = [row for row in full[:-1] if row not in (setup, full_test)] + [[w for part in last for w in part]]
        # test_test_parts.py checks that the three parts together are the whole test.
        self.assertEqual(ran, expected)

    def test_windows_ci_refuses_invalid_or_offline_shards_before_running_checks(self):
        for shard in ("", "all", "REST", "rest module"):
            with self.subTest(shard=shard):
                result = self.windows_probe(github="true", forced="", shard=shard)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout.strip(), "Invalid CK_WINDOWS_CI_SHARD: expected checks, "
                                 "rest, module-unit or module-integration")
        for shard in ("checks", "module-unit"):
            for github, forced, cargo_offline in (("false", "", ""), ("true", "1", ""), ("true", "", "true")):
                with self.subTest(shard=shard, github=github, forced=forced, cargo_offline=cargo_offline):
                    result = self.windows_probe(github=github, forced=forced, shard=shard,
                                                CARGO_NET_OFFLINE=cargo_offline)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertEqual(result.stdout.strip(), "CK_WINDOWS_CI_SHARD requires online GitHub Actions")

    def test_missing_windows_bun_cache_skips_only_bun_but_ci_runs_them(self):
        labels = ("Bun install", "Bun build", "Bun typecheck", "Bun test packages")
        reason = "Windows jobs have no offline Bun cache yet; GitHub CI runs these"
        ci = self.windows_rows(github="true", forced="", cache_available="0")
        ci_bun = [row for row in ci if row[1] in labels]
        self.assertEqual([row[1] for row in ci_bun], list(labels))
        self.assertTrue(all(row[0] == "check" for row in ci_bun))
        self.assertEqual(ci_bun[0][2:], ["bun", "install", "--frozen-lockfile"])
        for github, forced in (("false", ""), ("true", "1")):
            with self.subTest(github=github, forced=forced):
                local = self.windows_rows(github=github, forced=forced, cache_available="0")
                self.assertEqual([row for row in local if row[1] in labels],
                                 [["unchecked", label, reason] for label in labels])
                self.assertEqual([row for row in local if row[1] not in labels],
                                 [row for row in ci if row[1] not in labels])

    def test_missing_windows_bun_cache_records_four_unchecked_receipts(self):
        shell = '''
source scripts/windows-ci.sh
WINDOWS_MOTOR_HAS_OFFLINE_BUN_CACHE=0
uname() { echo MINGW64_NT; }
run_check() { printf 'CHECK:%s\\n' "$1"; }
windows_git_check() { :; }
run_expect() { :; }
record_arm() { printf 'ARM:%s:%s:%s\\n' "$1" "$2" "$3"; }
windows_ci
printf 'SUMMARY:%s\\n' "$GATE_UNCHECKED"
'''
        result = subprocess.run(["bash", "-c", shell], cwd=ROOT, text=True, check=True,
                                env=windows_env("true", "1"),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(sum(line.startswith("ARM:") for line in result.stdout.splitlines()), 4)
        for label in ("Bun install", "Bun build", "Bun typecheck", "Bun test packages"):
            self.assertIn(f"ARM:{label}:0:unchecked", result.stdout)
            self.assertIn(f"{label} (Windows jobs have no offline Bun cache yet; GitHub CI runs these)", result.stdout)
        self.assertNotIn("CHECK:Bun", result.stdout)
        self.assertIn("CHECK:Clippy", result.stdout)
        self.assertIn("CHECK:Endpoint hosts", result.stdout)

    def test_git_dependent_windows_check_is_unchecked_without_metadata(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            shell = '''
source "$WINDOWS_CI"
run_check() { echo 'unexpected Git-dependent check ran'; exit 7; }
record_arm() { printf 'ARM:%s:%s:%s\\n' "$1" "$2" "$3"; }
windows_git_check 'Git-dependent probe' false
printf 'UNCHECKED:%s\\n' "$GATE_UNCHECKED"
'''
            result = subprocess.run(["bash", "-c", shell], cwd=directory, text=True, check=True,
                                    env={**os.environ, "WINDOWS_CI": str(ROOT / "scripts/windows-ci.sh")},
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertIn("SKIPPING Git-dependent probe: Git metadata unavailable", result.stdout)
            self.assertIn("ARM:Git-dependent probe:0:unchecked", result.stdout)
            self.assertIn("UNCHECKED:Git-dependent probe", result.stdout)
            self.assertNotIn("unexpected", result.stdout)

    def test_git_dependent_windows_check_runs_when_ci_has_metadata(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / ".git").mkdir()
            shell = '''
source "$WINDOWS_CI"
git() { [[ "$*" = 'rev-parse --is-inside-work-tree' ]]; }
run_check() { printf 'CHECK:%s:%s:%s\\n' "$1" "$2" "$3"; }
record_arm() { echo 'unexpected skip receipt'; exit 7; }
windows_git_check 'Git-dependent probe' command argument
'''
            result = subprocess.run(["bash", "-c", shell], cwd=directory, text=True, check=True,
                                    env={**os.environ, "WINDOWS_CI": str(ROOT / "scripts/windows-ci.sh")},
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertIn("CHECK:Git-dependent probe:command:argument", result.stdout)
            self.assertNotIn("SKIPPING", result.stdout)

    def test_only_github_ci_can_populate_dependency_caches(self):
        spy = ('import json,os,sys; print(json.dumps(dict(args=sys.argv[1:], '
               'cargo_offline=os.getenv("CARGO_NET_OFFLINE"), toolchain=os.getenv("RUSTUP_TOOLCHAIN"), '
               'pathconv=os.getenv("MSYS_NO_PATHCONV"), arg_conv_excl=os.getenv("MSYS2_ARG_CONV_EXCL"))))')
        shell = '''
source scripts/windows-ci.sh
WINDOWS_MOTOR_HAS_OFFLINE_BUN_CACHE=1
uname() { echo MINGW64_NT; }
run_check() { if [[ "$1" = "Bun install" ]]; then python3 -c "$SPY" "${@:2}"; fi; }
windows_git_check() { run_check "$@"; }
run_expect() { :; }
windows_ci
'''
        for github, forced, offline in (("false", "", True), ("true", "", False), ("true", "1", True)):
            with self.subTest(github=github, forced=forced):
                result = subprocess.run(["bash", "-c", shell], cwd=ROOT, text=True, check=True,
                                        env=windows_env(github, forced, SPY=spy, RUSTUP_TOOLCHAIN="preinstalled-toolchain"),
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                row = json.loads(result.stdout)
                self.assertEqual(row["args"], ["bun", "install", "--frozen-lockfile"] + (["--offline"] if offline else []))
                self.assertEqual(row["cargo_offline"], "true" if offline else "")
                self.assertEqual(row["toolchain"], "preinstalled-toolchain")
                self.assertEqual(row["pathconv"], "1")
                self.assertEqual(row["arg_conv_excl"], "*")

    def test_only_github_windows_workspace_test_streams_progress(self):
        shell = '''
source scripts/windows-ci.sh
uname() { echo MINGW64_NT; }
run_check() { :; }
windows_git_check() { :; }
run_expect() { printf '%s:%s\\n' "$2" "${WINDOWS_CARGO_TEST_PROGRESS:-}"; }
windows_ci
'''
        checks = ["Windows Credential Manager round trips:", "Windows operator filesystem workflows:"]
        for github, forced, shard, expected in (
                ("true", "", None, [*checks, "Test:1", "Security-conformance suite (crash-safety seams):"]),
                ("false", "", None, [*checks, "Test:0", "Security-conformance suite (crash-safety seams):"]),
                ("true", "1", None, [*checks, "Test:0", "Security-conformance suite (crash-safety seams):"]),
                ("true", "", "checks", checks),
                ("true", "", "rest", ["Test:1", "Security-conformance suite (crash-safety seams):"]),
                ("true", "", "module-unit", ["Test:1"]),
                ("true", "", "module-integration", ["Test:1"])):
            with self.subTest(github=github, forced=forced, shard=shard):
                result = subprocess.run(["bash", "-c", shell], cwd=ROOT, text=True, check=True,
                                        env=windows_env(github, forced, shard),
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(result.stdout.splitlines(), expected)

    def test_windows_target_junction_treats_paths_as_data(self):
        remote = module("gate_remote", "scripts/gate-remote.py")
        link, target = Path("checkout & caller/target"), Path("cache %PATH% 'quoted'")
        with patch.object(remote.os, "name", "nt"), patch.object(remote.subprocess, "run") as run:
            remote.link_target(link, target)
        args, kwargs = run.call_args
        self.assertEqual(args[0][0], "powershell.exe")
        self.assertNotIn(str(link), " ".join(args[0]))
        self.assertNotIn(str(target), " ".join(args[0]))
        self.assertEqual(kwargs["env"]["CK_GATE_LINK"], str(link))
        self.assertEqual(kwargs["env"]["CK_GATE_TARGET"], str(target))
        self.assertTrue(kwargs["check"])

    def test_local_lanes_wait_for_both_captures_and_remotes_overlap(self):
        gate = runtime.Gate()
        submitted = threading.Barrier(2)
        local_started = threading.Event()
        captures = []

        def job(label, command, remote=False, captured=None):
            if remote:
                assert captured is not None
                submitted.wait(timeout=5)
                self.assertFalse(local_started.is_set())
                captures.append(label)
                captured.set()
                self.assertTrue(local_started.wait(timeout=5))
            else:
                self.assertCountEqual(captures, ["Linux", "Windows"])
                local_started.set()

        with patch.object(gate, "job", job):
            gate.parallel([("Linux", [], True), ("Windows", [], "Windows"), ("local", [])])

    def test_windows_worker_reuses_readonly_snapshot_as_writable_copy(self):
        remote = module("gate_remote", "scripts/gate-remote.py")
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            sibling = scratch / "supervisor snapshot"
            contract = sibling / "docs/push-sealed-payload.md"
            contract.parent.mkdir(parents=True)
            contract.write_text("contract document")

            def worker(command, cwd):
                self.assertEqual(command, ["bash", "scripts/gate.sh", "--lane", "windows-ci"])
                self.assertEqual(os.environ["CK_WINDOWS_GATE_OFFLINE"], "1")
                self.assertEqual(os.environ["CARGO_NET_OFFLINE"], "true")
                self.assertEqual((scratch / "subconscious/docs/push-sealed-payload.md").read_text(), "contract document")
                return subprocess.CompletedProcess(command, 0)

            with patch.object(remote, "stable_scratch", return_value=scratch), \
                    patch.object(remote, "copy_windows_snapshot") as copy, \
                    patch.object(remote, "copy_checkout", side_effect=AssertionError("Windows must not clone Git history")), \
                    patch.object(remote, "forget_binaries_from_another_copy"), \
                    patch.dict(remote.os.environ), \
                    patch.object(remote.subprocess, "run", side_effect=worker):
                self.assertEqual(remote.main(["windows", "--sibling", str(sibling)]), 0)
            copy.assert_called_once()

    def test_windows_worker_copies_staged_source_without_git_metadata(self):
        remote = module("gate_remote", "scripts/gate-remote.py")
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            # Resolved: on macOS the temp dir sits under /var, a symlink to /private/var,
            # so the target link's resolved path would never equal an unresolved source.
            root = Path(directory).resolve()
            source = root / "snapshot"
            source.mkdir()
            (source / "staged.txt").write_bytes(b"staged, uncommitted bytes\n")
            (source / "target").mkdir()
            (source / "target/old-artifact").write_text("cached, not copied")
            sibling = root / "sibling"
            (sibling / "docs").mkdir(parents=True)
            (sibling / "docs/push-sealed-payload.md").write_text("contract document")
            scratch = root / "working"
            scratch.mkdir()
            self.assertFalse((source / ".git").exists())

            def worker(command, **kwargs):
                self.assertEqual(command, ["bash", "scripts/gate.sh", "--lane", "windows-ci"],
                                 "Windows staged files must not trigger git clone/read-tree")
                checkout = kwargs["cwd"]
                self.assertEqual((checkout / "staged.txt").read_bytes(), b"staged, uncommitted bytes\n")
                self.assertFalse((checkout / ".git").exists())
                self.assertTrue((checkout / "target").is_symlink())
                self.assertEqual((checkout / "target").resolve(), source / "target")
                return subprocess.CompletedProcess(command, 0)

            with patch.object(remote.Path, "cwd", return_value=source), \
                    patch.object(remote, "stable_scratch", return_value=scratch), \
                    patch.object(remote, "forget_binaries_from_another_copy"), \
                    patch.dict(remote.os.environ), \
                    patch.object(remote.subprocess, "run", side_effect=worker):
                self.assertEqual(remote.main(["windows", "--sibling", str(sibling)]), 0)


if __name__ == "__main__":
    unittest.main()
