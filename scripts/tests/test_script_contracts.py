#!/usr/bin/env python3
"""Hermetic regression controls for shell diagnostics and release policy.

External commands run through scratch executables; no live vault or forge is changed.
"""
import fnmatch
import hashlib
import importlib.util
import json
import os
from pathlib import Path
from queue import Queue
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread, Timer
from typing import Any, cast
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
CAUSES = 'causes-claustrum.json'
CAUSES_BYTES = '{"sample":"café"}\n'.encode()
RELEASE_RUNNERS = {
    'darwin-arm64': 'macos-15',
    'darwin-x64': 'macos-15',
    'linux-x64': 'ubuntu-latest',
    'linux-arm64': 'ubuntu-24.04-arm',
    'windows-x64': 'windows-latest',
    'windows-arm64': 'windows-11-arm',
}


def commit_causes(root):
    (root / CAUSES).write_bytes(CAUSES_BYTES)
    git = ['git', '-C', os.fspath(root)]
    subprocess.run([*git, 'init', '-q'], check=True, capture_output=True)
    subprocess.run([*git, 'add', CAUSES], check=True, capture_output=True)
    subprocess.run([*git, '-c', 'user.name=Release Test', '-c', 'user.email=test@example.invalid',
                    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture causes'], check=True, capture_output=True)
    subprocess.run([*git, '-c', 'tag.gpgsign=false', 'tag', 'v1.2.3'], check=True, capture_output=True)
    return subprocess.check_output([*git, 'rev-parse', 'v1.2.3^{commit}'], text=True).strip()


def module(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), ROOT / 'scripts' / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def text(name):
    return (ROOT / name).read_text()


def workspace_core_version():
    match = re.search(
        r'(?ms)^\[workspace\.metadata\.release\]\s*requires_core\s*=\s*"([^"]+)"',
        text('Cargo.toml'),
    )
    if match is None:
        raise AssertionError('Cargo.toml is missing workspace.metadata.release.requires_core')
    return match.group(1)


def workspace_store_format():
    match = re.search(r'(?m)^store_format = (\d+)$', text('Cargo.toml'))
    if match is None:
        raise AssertionError('Cargo.toml is missing workspace.metadata.release.store_format')
    return int(match.group(1))


def release_manifest_body():
    return {'requires_core': workspace_core_version(), 'stores': {'store.db': workspace_store_format()},
            'restore': {'how': 'running', 'copies': True}}


def artifact_pattern_matches(pattern, name):
    """Match an artifact name against a download-artifact pattern.

    Handles the {a,b} alternatives and * wildcards used in the workflow's pattern.
    """
    match = re.search(r'\{([^{}]*)\}', pattern)
    if match is None:
        candidates = [pattern]
    else:
        candidates = [pattern[:match.start()] + part + pattern[match.end():]
                      for part in match.group(1).split(',')]
    return any(fnmatch.fnmatchcase(name, candidate) for candidate in candidates)


def wrapped_note_lines(markdown):
    """1-based line numbers where a paragraph or list item wraps onto another line.

    GitHub renders release notes showing single line breaks, so a sentence split
    across source lines appears broken mid-sentence on the release page. Fenced code
    blocks keep their own line breaks; separate list items and headings start a new
    block rather than continuing the previous line.
    """
    wrapped = []
    fence = None
    can_continue = False
    for number, raw in enumerate(markdown.splitlines(), start=1):
        stripped = raw.strip()
        if fence is not None:
            if stripped.startswith(fence):
                fence = None
                can_continue = False
            continue
        if stripped.startswith('```') or stripped.startswith('~~~'):
            fence = stripped[:3]
            can_continue = False
            continue
        if not stripped:
            can_continue = False
            continue
        starts_block = bool(re.match(r'^(?:#{1,6}\s|[-*+]\s|\d+[.)]\s|>|\|)', stripped))
        if can_continue and not starts_block:
            wrapped.append(number)
        is_rule = bool(re.fullmatch(r'[-*_]{3,}', stripped))
        can_continue = not (stripped.startswith('#') or is_rule)
    return wrapped


def shell_function(path, name):
    source = text(path)
    start = source.index(name + '() {')
    end = source.index('\n}', start) + 2
    return source[start:end]


# watch-ci.sh with a stub gh and a no-op sleep finishes in well under a second; this
# bound only stops a hung watcher from stalling the suite. It once was 3 s, and that
# failed under a load average above 140, where starting bash alone can take seconds.
# Tests assert the outcome, never how fast it arrived.
WATCH_HANG_GUARD_SECONDS = 120


class ScriptContracts(unittest.TestCase):
    def test_ckdev_matcher_has_statement_local_controls(self):
        guard = module('check-ckdev-execution')
        rust = '''
        let wrapped = Command::new(ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-auth")), &root));
        let direct = Command::new(env!("CARGO_BIN_EXE_ck-auth"));
        let safe = ckdev_binary(Path::new("target/debug/ck-claustrum"), &root);
        let wrapped_alias = Command::new(&safe);
        let direct_alias = "target/debug/ck-claustrum";
        Command::new(direct_alias);
        // Command::new("ck-auth");
        let fixture = r#"Command::new("ck-auth")"#;
        Command::new("curl");
        '''
        self.assertEqual(guard.code_violations(rust), [
            'Command::new(env!("CARGO_BIN_EXE_ck-auth"))',
            'Command::new(direct_alias)',
        ], 'direct spawn immediately after a wrapped spawn must be refused')
        ts = 'Bun.spawn([ckdev_binary(binary, scratch)]);\nBun.spawn(["target/release/ck-auth", "--version"]);'
        self.assertEqual(guard.code_violations(ts, True), ['spawn("target/release/ck-auth")'])
        shell = '''
        smoke_binary="$(ckdev_binary "$STAGE/$bin" "$scratch")"
        "$smoke_binary" --version
        "$STAGE/$bin" --version
        DEPLOYED_BIN="${HOME}/.local/share/cortexkit/bin/ck-auth"
        "$DEPLOYED_BIN" --version
        codesign -dv "$STAGE/$bin"
        for b in ck-auth ck-claustrum; do
          "$b" --version
        done
        '''
        self.assertEqual(guard.shell_violations(shell), ['$STAGE/$bin', '$b'])
        self.assertEqual(guard.python_violations('subprocess.run(["/tmp/ck-auth", "--version"])'),
                         ["subprocess.run(['/tmp/ck-auth', '--version'])"])
        self.assertEqual(len(guard.python_violations('binary = Path("/tmp") / "ck-auth"\nsubprocess.run([binary])')), 1)
        self.assertEqual(guard.code_violations('fn one() { let bin = ckdev_binary(src, root); Command::new(bin); } fn two(bin: &Path) { Command::new(bin); }'), ['Command::new(bin)'])
        self.assertEqual(guard.code_violations('let reason = "long message\\\n next line";\nCommand::new(env!("CARGO_BIN_EXE_ck-auth"));'), ['Command::new(env!("CARGO_BIN_EXE_ck-auth"))'])
        self.assertEqual(guard.code_violations("fn launch(binary: &'static str) { Command::new(binary); }"), ['Command::new(binary)'])
        self.assertEqual(guard.code_violations('Command::new(env!("CUSTOM_BINARY"));'), ['Command::new(env!("CUSTOM_BINARY"))'])
        # Re-executing the test binary itself is allowed; any other current_exe use is not.
        self.assertEqual(guard.code_violations('Command::new(std::env::current_exe().unwrap());'), [])
        self.assertEqual(guard.code_violations('let exe = std::env::current_exe().unwrap().with_file_name("ck-auth");\nCommand::new(exe);'), ['Command::new(exe)'])
        self.assertEqual(guard.violations(Path('ci.yml'), 'run: target/debug/ck-auth --version'), ['target/debug/ck-auth'])
        self.assertEqual(guard.shell_violations('fake="$(echo ckdev_binary /tmp/ck-auth)"\n"$fake" --version'), ['$fake'])

    def test_ckdev_shared_command_has_argument_local_controls(self):
        guard = module('check-ckdev-execution')
        rust = '''
        use cortexkit_test_support::{ckdev_binary, dev_command};
        dev_command(ckdev_binary(src));
        cortexkit_test_support::dev_command(cortexkit_test_support::ckdev_binary(src));
        let staged = ckdev_binary(src);
        dev_command(&staged);
        dev_command(env!("CARGO_BIN_EXE_ck-auth"));
        cortexkit_test_support::dev_command("target/debug/ck-claustrum");
        let raw = "target/debug/ck-auth";
        dev_command(raw);
        dev_command(ckdev_binary(src)); dev_command(src);
        '''
        self.assertEqual(guard.code_violations(rust), [
            'dev_command(env!("CARGO_BIN_EXE_ck-auth"))',
            'dev_command("target/debug/ck-claustrum")',
            'dev_command(raw)',
            'dev_command(src)',
        ])

    def test_process_measurement_recognizes_only_production_directories(self):
        measure = module('measure-ckdev-processes')
        home = Path.home()
        self.assertFalse(measure.forbidden(os.fspath(home / '.local/share/cortexkit/bin/ck-auth')))
        self.assertFalse(measure.forbidden(os.fspath(home / '.local/share/cortexkit/staging/rev/ck-auth')))
        self.assertFalse(measure.forbidden('/tmp/ckdev-auth'))
        self.assertTrue(measure.forbidden('/tmp/ck-auth'))
        self.assertTrue(measure.forbidden('/repo/target/staged/rev/ck-auth'))

    def test_repo_ckdev_execution_fence(self):
        guard = module('check-ckdev-execution')
        paths, bad = guard.scan(ROOT)
        self.assertGreater(len(paths), 50, 'source population must not disappear')
        self.assertEqual(bad, [], 'development execution bypasses ckdev helper')

    def test_ckdev_shell_helper_copies_and_never_links(self):
        artifact = self.root / 'ck-auth'
        artifact.write_text('artifact bytes')
        artifact.chmod(0o755)
        # A hard link would succeed here, so a helper that still links fails the
        # inode check below rather than slipping through a copy fallback.
        result = self.run_shell('source scripts/lib/ckdev-binary.sh; ckdev_binary "$HOME/ck-auth" "$HOME"')
        self.assertEqual(result.returncode, 0, result.stdout)
        copy = Path(result.stdout.strip())
        self.assertEqual(copy.name, 'ckdev-auth')
        self.assertNotEqual(copy.stat().st_ino, artifact.stat().st_ino)
        self.assertEqual(copy.read_bytes(), artifact.read_bytes())
        self.assertTrue(os.access(copy, os.X_OK), 'the copy must stay executable')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.env = dict(os.environ, HOME=os.fspath(self.root), REPO='scratch/repo',
                        PATH=os.fspath(self.bin) + ':' + os.environ['PATH'], OPERATOR_GH_FALLBACK_PATHS='',
                        REQUIRES_CORE=workspace_core_version(),
                        STORE_FORMAT=str(workspace_store_format()))

    def executable(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/bash\n' + body + '\n')
        path.chmod(0o700)
        return path

    def run_shell(self, source, env=None, cwd=None, timeout=10):
        return subprocess.run(['bash', '-c', 'set -euo pipefail\n' + source],
                              env=env or self.env, cwd=cwd or ROOT, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)

    def test_skip_notice_survives_large_output(self):
        source = 'record_arm() { :; }\n' + shell_function('scripts/gate.sh', 'run_expect')
        large = self.root / 'large'
        large.write_text('SKIPPING arm\n' + 'x' * (2 * 1024 * 1024) + '\ntest result: ok. 1 passed\n')
        result = self.run_shell('fail() { echo "$1"; exit 1; }\n' + source + '\nrun_expect 1 probe cat ' + repr(os.fspath(large)))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('skipped an arm', result.stdout)

    def progressive_cargo_probe(self, child):
        return '\n'.join([
            'set -euo pipefail', 'source scripts/windows-ci.sh',
            *(shell_function('scripts/gate.sh', name) for name in ('record_arm', 'fail', 'run_expect')),
            'WINDOWS_CARGO_TEST_PROGRESS=1 run_expect 1 probe "$PROBE_PYTHON" -c "$PROBE_CHILD"',
        ]), dict(self.env, PROBE_PYTHON=sys.executable, PROBE_CHILD=child)

    def test_windows_cargo_progress_arrives_before_the_test_command_finishes(self):
        shell, env = self.progressive_cargo_probe(r'''
import os, sys
os.write(2, b'\x1b[1m\x1b[32m     Running\x1b[0m unittests src\\lib.rs '
            b'(D:\\not for the log\\target\\debug\\deps\\claustrum-a123.exe)\r\n')
os.write(1, b'\r\nrunning 1 test\r\n')
os.write(1, b'do not print this test-body output\r\n')
os.write(1, b'test module::case has been running for over 60 seconds\r\n')
os.write(1, b'test not/a/name has been running for over 60 seconds\r\n')
os.write(1, b'test not_a_number has been running for over data seconds\r\n')
os.write(1, b'test result: ok. 1 passed; 0 failed\r\n')
os.write(2, b'     Running tests/second.rs (target/debug/deps/second-a456)\n')
if sys.stdin.buffer.read(1) != b'!':
    sys.exit(7)
os.write(1, b'test result: ok. 1 passed; 0 failed\n')
''')
        with subprocess.Popen(['bash', '-c', shell], cwd=ROOT, env=env, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            stdin, stdout = proc.stdin, proc.stdout
            assert stdin is not None and stdout is not None
            lines = Queue()

            def read_output():
                for line in stdout:
                    lines.put(line.rstrip('\n'))

            reader = Thread(target=read_output)
            reader.start()
            try:
                for expected in ('', '=== probe ===',
                                 '  [test progress] running claustrum-a123.exe',
                                 '  [test progress] claustrum-a123.exe: module::case running for over 60 seconds',
                                 '  [test progress] claustrum-a123.exe ended',
                                 '  [test progress] running second-a456'):
                    self.assertEqual(lines.get(timeout=10), expected)
                self.assertIsNone(proc.poll())
                # The child cannot exit normally until the live progress was read.
                stdin.write('!')
            finally:
                stdin.close()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
                finally:
                    reader.join(timeout=10)
            self.assertFalse(reader.is_alive())
            remainder = []
            while not lines.empty():
                remainder.append(lines.get_nowait())
        self.assertEqual(proc.returncode, 0, remainder)
        self.assertEqual(remainder[:3], ['  [test progress] second-a456 ended', *['test result: ok. 1 passed; 0 failed'] * 2])
        self.assertEqual(len(remainder), 4, remainder)
        self.assertTrue(remainder[3].startswith('CK_GATE_ARM '), remainder)
        arm = json.loads(remainder[3].removeprefix('CK_GATE_ARM '))
        self.assertEqual((arm['status'], arm['passed'], arm['floor']), ('passed', 2, 1))

    def test_windows_cargo_progress_keeps_the_failure_status_and_diagnostics(self):
        shell, env = self.progressive_cargo_probe(r'''
import sys
print('     Running unittests src/lib.rs (target/debug/deps/first-a123.exe)')
print('test result: ok. 1 passed; 0 failed')
print('     Running tests/second.rs (target/debug/deps/second-a456.exe)')
print('running 1 test')
print('test module::case ... FAILED')
print('failures:')
print('---- module::case stdout ----')
print('test unrelated::lookalike has been running for over 60 seconds')
print('     Running tests/lookalike.rs (target/debug/deps/lookalike.exe)')
print('test result: FAILED. 0 passed; 1 failed')
sys.stderr.write('synthetic failure diagnostic without a final newline')
sys.exit(101)
''')
        result = self.run_shell(shell, env)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual([line for line in result.stdout.splitlines() if '[test progress]' in line], [
            '  [test progress] running first-a123.exe', '  [test progress] first-a123.exe ended',
            '  [test progress] running second-a456.exe'])
        for diagnostic in ('---- module::case stdout ----', 'test unrelated::lookalike has been running for over 60 seconds',
                           'test result: FAILED. 0 passed; 1 failed', 'synthetic failure diagnostic without a final newline',
                           'GATE FAILED: probe', '"status": "failed"'):
            self.assertIn(diagnostic, result.stdout)

    def test_windows_cargo_progress_goes_on_after_a_failed_program(self):
        # Cargo runs the other programs all the same, and one of them may hang.
        shell, env = self.progressive_cargo_probe(r'''
import sys
print("""     Running tests/first.rs (target/debug/deps/first-a123.exe)
running 2 tests
test module::case ... FAILED

failures:

---- module::case stdout ----
     Running tests/lookalike.rs (target/debug/deps/lookalike.exe)
running 1 test
test unrelated::lookalike has been running for over 60 seconds
test result: FAILED. 0 passed; 1 failed
failures:
    something else
test result: FAILED. 0 passed; 1 failed
     Running tests/lookalike.rs (target/debug/deps/lookalike.exe)


failures:
    module::case

test result: FAILED. 1 passed; 1 failed
     Running tests/second.rs (target/debug/deps/second-b456.exe)
running 1 test
test module::hung has been running for over 60 seconds""", flush=True)
# Ends only when the progress of the second program has been read.
if sys.stdin.read(1) != "!": sys.exit(7)
sys.exit(101)
''')
        with subprocess.Popen(['bash', '-c', shell], cwd=ROOT, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
            # Without the progress the probe would wait for its answer forever.
            guard = Timer(30, proc.stdin.close)
            guard.start()
            seen = []
            for line in proc.stdout:
                if '[test progress]' in line:
                    seen.append(line.rstrip('\n'))
                    if 'module::hung' in line:
                        proc.stdin.write('!')
                        proc.stdin.flush()
            guard.cancel()
        self.assertEqual(seen, [
            '  [test progress] running first-a123.exe', '  [test progress] first-a123.exe ended',
            '  [test progress] running second-b456.exe',
            '  [test progress] second-b456.exe: module::hung running for over 60 seconds'])
        self.assertEqual(proc.returncode, 1)

    def test_windows_cargo_progress_passes_the_runners_own_reports_on(self):
        # The output of a program that shared the machine comes after its end, so nothing in it
        # may look like progress. A line that only resembles a report stays in the log.
        shell, env = self.progressive_cargo_probe(r'''
print('  [test progress] running first')
print('  [test progress] first: m::slow running for over 60 seconds')
print('     Running tests/first.rs (target/debug/deps/first-a123.exe)')
print('running 1 test')
print('test m::slow has been running for over 60 seconds')
print('test m::slow ... ok')
print('test result: ok. 1 passed; 0 failed')
print('  [test progress] first: m::slow finished')
print('  [test progress] first ended')
print('  [test progress] running $(second)')
''')
        result = self.run_shell(shell, env)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual([line for line in result.stdout.splitlines() if '[test progress]' in line], [
            '  [test progress] running first', '  [test progress] first: m::slow running for over 60 seconds',
            '  [test progress] first: m::slow finished', '  [test progress] first ended'])

    def test_windows_cargo_progress_keeps_skip_and_count_checks(self):
        for output, failure in (('SKIPPING probe\ntest result: ok. 1 passed', 'probe skipped an arm'),
                                ('test result: ok. 0 passed', 'probe ran 0 tests, expected at least 1')):
            with self.subTest(failure=failure):
                shell, env = self.progressive_cargo_probe(f'print({output!r})')
                result = self.run_shell(shell, env)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(failure, result.stdout)
                self.assertIn('"status": "failed"', result.stdout)

    def ratchet(self, ours, target):
        floor = self.root / 'gate.sh'
        floor.write_text(ours)
        self.executable('git', 'if [ "$1" = show ]; then cat "$TARGET_FILE"; else echo abc1234; fi')
        target_file = self.root / 'target'
        target_file.write_text(target)
        env = dict(self.env, TARGET_FILE=os.fspath(target_file))
        return self.run_shell('fail() { echo "$1"; exit 1; }\n' + shell_function('scripts/gate.sh', 'assert_floor_not_lowered') + '\nassert_floor_not_lowered ' + repr(os.fspath(floor)), env)

    def test_missing_local_floor_has_diagnostic(self):
        result = self.ratchet('', 'run_expect 1 "workspace"\n')
        self.assertIn('cannot read this tree', result.stdout)
        self.assertEqual(result.returncode, 1)

    def test_missing_target_floor_is_unchecked(self):
        result = self.ratchet('run_expect 1 "workspace"\n', '')
        self.assertEqual(result.returncode, 0)
        self.assertIn('UNCHECKED', result.stdout)

    def test_floor_comparison_reaches_the_final_lane_verdict(self):
        floor = self.root / 'gate.sh'
        floor.write_text('run_expect 2 "workspace"\n')
        self.executable('git', '''
if [ "$1" = show ]; then
    case "$TARGET" in
        missing) exit 1 ;;
        empty) exit 0 ;;
        *) printf 'run_expect %s "workspace"\n' "$TARGET" ;;
    esac
else echo abc1234; fi''')
        script = '\n'.join(shell_function('scripts/gate.sh', name) for name in
                           ('run_check', 'assert_floor_not_lowered', 'lane_verdict')) + '''
record_arm() { echo "ARM:$1:$3"; }
fail() { echo "$1"; exit 1; }
run_check 'floor ratchet' assert_floor_not_lowered "$FLOOR"
run_check later true
lane_verdict'''
        for target, reason in [('missing', 'cannot resolve'), ('empty', 'no floor in'), ('2', None), ('3', None)]:
            with self.subTest(target=target):
                env = dict(self.env, TARGET=target, FLOOR=os.fspath(floor), GATE_UNCHECKED='',
                           CK_GATE_FLOOR_TARGET='origin/master', CK_GATE_FLOOR_LOWER_REASON='')
                result = self.run_shell(script, env)
                if target == '3':
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn('workspace floor is 2', result.stdout)
                    self.assertNotIn('GATE PASSED', result.stdout)
                    continue
                self.assertEqual(result.returncode, 0, result.stdout)
                last = result.stdout.splitlines()[-1].rstrip()
                if reason:
                    self.assertEqual(result.stdout.count('CK_GATE_UNCHECKED '), 1)
                    self.assertIn('ARM:floor ratchet:unchecked', result.stdout)
                    self.assertEqual(last, 'GATE PASSED WITH UNCHECKED ARMS -- floor ratchet '
                                           f'({reason} origin/master)')
                else:
                    self.assertIn('ARM:floor ratchet:passed', result.stdout)
                    self.assertNotIn('UNCHECKED', result.stdout)
                    self.assertTrue(last.startswith('GATE PASSED --'), last)

    def test_incomplete_unchecked_notice_does_not_pass(self):
        script = shell_function('scripts/gate.sh', 'run_check') + '''
fail() { echo "$1"; exit 1; }
record_arm() { :; }
run_check probe echo CK_GATE_UNCHECKED'''
        result = self.run_shell(script)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('probe: malformed unchecked result', result.stdout)

    def test_large_target_floor_survives_pipefail(self):
        result = self.ratchet('run_expect 2 "workspace"\n', 'run_expect 1 "workspace"\n' + '# filler\n' * 300000)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('workspace floor 2 >=', result.stdout)

    def test_gate_resolves_relative_script_before_chdir(self):
        source = text('scripts/gate.sh')
        prefix = source[:source.index('BUN=')]
        probe = self.root / 'checkout' / 'scripts'
        probe.mkdir(parents=True)
        (probe / 'gate.sh').write_text(prefix + '\nfile="${SCRIPT_PATH:-$0}"\n[ -f "$file" ]\n')
        result = subprocess.run(['bash', './gate.sh'], cwd=probe, capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn('"$0")', source[source.index('BUN='):])
        self.assertNotIn('"$0"', source[source.index('BUN='):])

    def ladder(self, mode, staged=False):
        deployed = self.root / '.local/share/cortexkit/bin'
        deployed.mkdir(parents=True)
        body = 'case "$1" in\n--version) echo "binary (abc1234)";;\nstatus) echo "vault: ok";;\nmint-handle) exit 1;;\nesac\n'
        for name in ('ck-auth', 'ck-claustrum'):
            path = deployed / name
            path.write_text('#!/bin/bash\n' + body)
            path.chmod(0o700)
        if mode == 'killed':
            (deployed / 'ck-auth').write_text('#!/bin/bash\nkill -9 $$\n')
        elif mode == 'missing':
            (deployed / 'ck-auth').unlink()
        elif mode == 'degraded':
            (deployed / 'ck-auth').write_text('#!/bin/bash\ncase "$1" in --version) echo "binary (abc1234)";; status) echo "vault: degraded"; exit 1;; *) exit 1;; esac\n')
        self.executable('codesign', 'exit 1' if mode == 'unsigned' else 'echo "Identifier=$(basename "${@: -1}")" >&2')
        self.executable('pgrep', 'printf "12\\n13\\n"' if mode == 'multiple' else 'exit 1')
        args = ['bash', os.fspath(ROOT / 'scripts/accept-deploy.sh'), 'abc1234']
        if staged:
            stage = self.root / 'stage'
            stage.mkdir()
            for name in ('ck-auth', 'ck-claustrum'):
                (stage / name).write_text('staged')
            args.append(os.fspath(stage))
        return subprocess.run(args, env=self.env, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)

    def test_killed_binary_diagnostic_is_reachable(self):
        result = self.ladder('killed')
        self.assertIn('KILLED on exec', result.stdout)
        self.assertIn('REFUSED:', result.stdout)

    def test_missing_binary_digest_is_diagnosed(self):
        result = self.ladder('missing', True)
        self.assertIn('digest could not be read', result.stdout)
        self.assertIn('REFUSED:', result.stdout)

    def test_unsigned_binary_diagnostic_is_reachable(self):
        result = self.ladder('unsigned')
        self.assertIn('<unsigned>', result.stdout)
        self.assertIn('REFUSED:', result.stdout)

    def test_degraded_vault_is_diagnosed(self):
        result = self.ladder('degraded')
        self.assertIn('degraded is not automatically', result.stdout)
        self.assertIn('REFUSED:', result.stdout)

    def test_multiple_daemon_pids_are_refused(self):
        result = self.ladder('multiple')
        self.assertIn('multiple ck-claustrum processes', result.stdout)
        self.assertIn('REFUSED:', result.stdout)

    def test_lsof_large_output_is_drained_before_selecting_fields(self):
        self.executable('pgrep', 'echo 12')
        self.executable('lsof', 'echo "cmd 12 user txt REG 1 2 99 /scratch/ck-claustrum"; echo "cmd 12 user cwd REG 1 2 99 $HOME/.local/share/cortexkit/claustrum/store.db"; python3 -c "print(\'x\' * 2097152)"')
        deployed = self.root / '.local/share/cortexkit/bin'
        deployed.mkdir(parents=True)
        for name in ('ck-auth', 'ck-claustrum'):
            binary = deployed / name
            binary.write_text('#!/bin/bash\ncase "$1" in --version) echo "binary (abc1234)";; status) echo "vault: ok";; *) exit 1;; esac\n')
            binary.chmod(0o700)
        self.executable('codesign', 'echo "Identifier=$(basename "${@: -1}")" >&2')
        result = self.run_shell('bash scripts/accept-deploy.sh abc1234')
        self.assertIn('open store is', result.stdout)
        self.assertIn('REFUSED:', result.stdout)

    def test_first_deployment_is_allowed_and_unknown_revision_diagnosed(self):
        source = text('scripts/release-build.sh')
        start = source.index('DEPLOYED_BIN=') if 'DEPLOYED_BIN=' in source else source.index('DEPLOYED_REV=')
        block = source[start:source.index('find target/staged', start)]
        result = self.run_shell(block + '\necho CONTINUED')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('first deployment', result.stdout)
        deployed = self.root / '.local/share/cortexkit/bin'
        deployed.mkdir(parents=True)
        path = deployed / 'ck-auth'
        path.write_text('#!/bin/bash\necho "binary (unknown)"\n')
        path.chmod(0o700)
        result = self.run_shell(block)
        self.assertIn('cannot name its revision', result.stdout)

    def audit_store(self, corrupt=False, other_key=False, quoted=False, stored_manifest=False, missing_payload=False, broken_manifests=False):
        data = self.root / ("data'quoted" if quoted else 'data')
        payloads = data / 'signed-payloads'
        payloads.mkdir(parents=True)
        store = data / 'store.db'
        if corrupt:
            store.write_text('not sqlite')
        else:
            payload = payloads / 'manifest-v1.json'
            payload.write_text('{"manifest_version":1}')
            digest = hashlib.sha256(payload.read_bytes()).hexdigest()
            db = sqlite3.connect(store)
            db.execute('CREATE TABLE audit_log (seq INTEGER, ts_ms INTEGER, op TEXT, credential_id TEXT, payload_hash TEXT)')
            key = 'other:key' if other_key else 'signing:gh-manifest-root:1'
            db.execute('INSERT INTO audit_log VALUES (1,0,?,?,?)', ('approval', key, digest))
            if other_key:
                db.execute('INSERT INTO audit_log VALUES (2,0,?,?,?)', ('approval', 'signing:gh-manifest-root:1', 'deadbeef'))
            if stored_manifest:
                db.execute('CREATE TABLE gh_manifests (version INTEGER PRIMARY KEY, manifest_bytes BLOB, manifest_sha256 TEXT)')
                db.execute('INSERT INTO gh_manifests VALUES (1,?,?)', (payload.read_bytes(), digest))
            if broken_manifests:
                db.execute('CREATE TABLE gh_manifests (wrong_column TEXT)')
            db.commit()
            db.close()
            if missing_payload:
                payload.unlink()
        return subprocess.run(['bash', 'scripts/audit-signed-payloads.sh', os.fspath(data)], cwd=ROOT, env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def test_unreadable_store_cannot_report_clean(self):
        result = self.audit_store(corrupt=True)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('REFUSING:', result.stdout)
        self.assertNotIn('CLEAN:', result.stdout)

    def test_payload_approval_is_bound_to_credential(self):
        result = self.audit_store(other_key=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('NO APPROVAL ROW', result.stdout)

    def test_payload_filename_is_passed_as_data(self):
        result = self.audit_store(quoted=True)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_payload_retained_in_manifest_row_needs_no_file(self):
        result = self.audit_store(stored_manifest=True, missing_payload=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('gh_manifests version 1', result.stdout)
        self.assertNotIn('BYTES NOT RETAINED', result.stdout)

    def test_payload_missing_from_legacy_store_is_still_a_finding(self):
        result = self.audit_store(missing_payload=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('BYTES NOT RETAINED', result.stdout)

    def test_payload_unmatched_approval_is_not_hidden_by_manifest_table(self):
        result = self.audit_store(stored_manifest=True, other_key=True, missing_payload=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('BYTES NOT RETAINED', result.stdout)
        self.assertNotIn('gh_manifests version 1', result.stdout)

    def test_payload_unreadable_manifest_rows_cannot_report_clean(self):
        result = self.audit_store(broken_manifests=True)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('REFUSING:', result.stdout)
        self.assertNotIn('CLEAN:', result.stdout)

    def test_trigger_probe_survives_transient_gh_failure_and_cleans_branch(self):
        self.executable('gh', 'if [ ! -e "$HOME/seen" ]; then touch "$HOME/seen"; exit 1; fi; echo 123')
        self.executable('git', 'echo "$*" >> "$HOME/git.log"; [ "$1" != commit-tree ] || echo abc1234')
        self.executable('sleep', ':')
        workflow = self.root / 'ci.yml'
        workflow.write_text('name: CI\n')
        source = shell_function('scripts/train-push.sh', 'run_trigger_probe')
        result = self.run_shell('say() { echo "$*"; }; refuse() { echo "$*"; exit 2; }; remote=origin; head_sha=abc1234; tests_workflow_name=ci.yml; tests_workflow=' + repr(os.fspath(workflow)) + '; probe_marker="$HOME/proven"; repo_slug=scratch/repo; OPERATOR_GH=gh; probe_attempts=2; probe_sleep=0\n' + source + '\nrun_trigger_probe')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('--delete train/trigger-probe', (self.root / 'git.log').read_text())
        self.assertTrue((self.root / 'proven').exists())

    def test_watch_bounds_failed_reads(self):
        self.executable('gh', 'exit 1')
        self.executable('sleep', ':')
        result = subprocess.run(['bash', 'scripts/watch-ci.sh', '123'], cwd=ROOT, env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=WATCH_HANG_GUARD_SECONDS)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('giving up after 5', result.stdout)

    def test_cancelled_run_is_superseded_not_red(self):
        self.executable('gh', 'case "$*" in *"--json status,conclusion,jobs"*) echo "completed|cancelled|";; *"--json status"*) echo completed;; *"--json conclusion"*) echo cancelled;; esac')
        result = subprocess.run(['bash', 'scripts/watch-ci.sh', '123'], cwd=ROOT, env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=WATCH_HANG_GUARD_SECONDS)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('CI_SUPERSEDED', result.stdout)

    def test_watch_names_the_failed_job_while_the_run_goes_on_and_after_it_ended(self):
        self.executable('sleep', ':')
        for snapshot in ('in_progress||Test (windows-module-cli)|7', 'completed|failure|Test (windows-module-cli)|7'):
            self.executable('gh', f'case "$*" in *"--json status,conclusion,jobs"*) echo "{snapshot}";; esac')
            with self.subTest(snapshot=snapshot):
                result = subprocess.run(['bash', 'scripts/watch-ci.sh', '123'], cwd=ROOT, env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=WATCH_HANG_GUARD_SECONDS)
                self.assertEqual(result.returncode, 1, result.stdout)
                # train-push.sh reads the name from this form.
                self.assertRegex(result.stdout, r"job='Test \(windows-module-cli\)'")

    def test_default_workflow_is_ci(self):
        for path in ('scripts/watch-ci.sh', 'scripts/train-push.sh'):
            self.assertIn('${WATCH_CI_WORKFLOW:-ci.yml}', text(path))

    def test_tags_only_and_filtered_push_do_not_promise_every_train(self):
        gates = module('lib/workflow-gates')
        for body in ({'tags': ['v*']}, {'branches': ['train/*']}, {'branches': ['train/**', '!train/blocked/**']}, {'branches-ignore': ['train/**']}, {'paths': ['src/**']}):
            self.assertFalse(gates.push_matches({'on': {'push': body}}, 'train/blocked/commit'), body)
        self.assertTrue(gates.push_matches({'on': {'push': {'branches': ['train/**']}}}, 'train/blocked/commit'))

    def test_threshold_scan_includes_private_and_indented_constants(self):
        controls = module('threshold-controls')
        for source in ('const MAX_ATTEMPTS: usize = 3;', '    pub const MAX_FILES: usize = 3;'):
            self.assertTrue(controls.THRESHOLD_NAME.search(source), source)

    def test_listed_threshold_must_still_exist(self):
        controls = module('threshold-controls')
        controls.ROOT = self.root
        (self.root / 'crates').mkdir()
        (self.root / 'missing.rs').write_text('const DIFFERENT: usize = 1;')
        controls.NAME_RULE_BLIND = {'GONE': 'missing.rs'}
        with self.assertRaises(SystemExit):
            controls.scan_source()

    def test_new_threshold_and_stale_unchecked_row_fail_closed(self):
        controls = module('threshold-controls')
        controls.ROOT = self.root
        crates = self.root / 'crates'
        crates.mkdir()
        source = crates / 'source.rs'
        source.write_text(''.join(f'const MAX_{i}: usize = 1;\n' for i in range(5)))
        controls.NAME_RULE_BLIND = {}
        controls.MANIFEST = self.root / 'manifest'
        controls.MANIFEST.write_text(''.join(f'UNCHECKED MAX_{i} crates/source.rs no exact boundary test yet\n' for i in range(4)))
        self.assertEqual(controls.main(), 1)
        controls.MANIFEST.write_text(controls.MANIFEST.read_text() + 'UNCHECKED MAX_4 crates/source.rs no exact boundary test yet\n')
        self.assertEqual(controls.main(), 0)
        source.write_text(source.read_text().replace('const MAX_4: usize = 1;', ''))
        self.assertEqual(controls.main(), 1)

    def test_same_named_limits_need_independent_manifest_rows(self):
        controls = module('threshold-controls')
        controls.ROOT = self.root
        controls.NAME_RULE_BLIND = {}
        controls.MANIFEST = self.root / 'manifest'
        crates = self.root / 'crates'
        crates.mkdir()
        for n in range(5):
            (crates / f'{n}.rs').write_text(f'const MAX_SIZE: usize = {n};\nfn check_{n}() {{}}')
        rows = [f'MAX_SIZE crates/{n}.rs check_{n}\n' for n in range(5)]
        controls.MANIFEST.write_text(''.join(rows[1:]))
        self.assertEqual(controls.main(), 1)
        controls.MANIFEST.write_text(''.join(rows))
        self.assertEqual(controls.main(), 0)
        controls.MANIFEST.write_text(''.join(rows).replace('check_2', 'missing'))
        self.assertEqual(controls.main(), 1)
        controls.MANIFEST.write_text(''.join(rows + rows[:1]))
        with self.assertRaises(SystemExit):
            controls.main()

    def test_inline_and_catalog_url_hosts_are_discovered(self):
        endpoints = module('endpoint-hosts')
        endpoints.ROOT = self.root
        endpoints.SOURCE_DIRS = [self.root]
        (self.root / 'engine_tests.rs').write_text('get("https://fixture.test/token");')
        (self.root / 'kill9_refresh_helper.rs').write_text('get("https://fixture.test/token");')
        (self.root / 'catalog.rs').write_text('fn probe() { get("https://api.example.test/token"); get("https://{host}/token"); }\n#[cfg(test)] mod tests { const URL: &str = "https://fixture.test"; }')
        self.assertEqual(endpoints.discover(), [('catalog.rs', 'INLINE_001', 'api.example.test')])

    def test_endpoint_scans_cover_split_crates_and_allow_absent_roots(self):
        endpoints = cast(Any, module('endpoint-hosts'))
        endpoints.SOURCE_DIRS = [self.root / path.relative_to(endpoints.ROOT)
                                 for path in endpoints.SOURCE_DIRS]
        endpoints.ROOT = self.root
        hosts = []
        domains = []
        for crates in [('credentials-core', 'credentials-module'),
                       ('claustrum-daemon', 'claustrum-cli', 'claustrum-outbound'),
                       ('claustrum-model', 'claustrum-providers')]:
            for crate in crates:
                relative = f'crates/{crate}/src/probe.rs'
                source = self.root / relative
                source.parent.mkdir(parents=True)
                domain = f'cortexkit-{crate}/scan/v1'
                source.write_text('const URL: &str = "https://api.example.test/token";\n'
                                  f'const DOMAIN: &[u8] = b"{domain}";\n')
                hosts.append((relative, 'URL', 'api.example.test'))
                domains.append((relative, domain, domain))
            with self.subTest(crates=crates):
                self.assertEqual(endpoints.discover(), sorted(hosts))
                self.assertEqual(endpoints.discover_domains(), sorted(domains))

    def test_endpoint_scan_excludes_standalone_oauth_import_tests(self):
        endpoints = cast(Any, module('endpoint-hosts'))
        endpoints.ROOT = self.root
        endpoints.SOURCE_DIRS = [self.root]
        (self.root / 'oauth_import_tests.rs').write_text('get("https://fixture.test/token");')
        (self.root / 'adapter.rs').write_text('get("https://api.example.test/token");')
        self.assertEqual(endpoints.discover(), [('adapter.rs', 'INLINE_001', 'api.example.test')])

    def test_fast_check_selects_core_with_each_split_crate(self):
        from unittest.mock import patch
        fast = module('fast-check')
        names = ['claustrum-model', 'claustrum-providers', 'credentials-core',
                 'credentials-module', 'cortexkit-claustrum-client']
        packages = [dict(id=name, name=name,
                         manifest_path=str(self.root / 'crates' / name / 'Cargo.toml'))
                    for name in names]
        metadata = dict(packages=packages, workspace_members=names)
        for leaf in ('claustrum-model', 'claustrum-providers'):
            for filename in ('Cargo.toml', 'src/lib.rs'):
                for untracked in (False, True):
                    path = f'crates/{leaf}/{filename}'
                    outputs = ['', path + '\0'] if untracked else [path + '\0', '']
                    with self.subTest(path=path, untracked=untracked), \
                            patch.object(fast, 'ROOT', self.root), \
                            patch.object(fast, 'output', side_effect=outputs):
                        crates, paths, members = fast.scope('base', metadata)
                        self.assertEqual(crates, [leaf, 'credentials-core'])
                        self.assertEqual(paths, {path})
                        self.assertEqual(members, packages)
        with patch.object(fast, 'ROOT', self.root), \
                patch.object(fast, 'output', side_effect=['Cargo.lock\0', '']):
            self.assertEqual(fast.scope('base', metadata)[0], sorted(names))

    def test_fast_check_runs_the_pin_and_catalog_tests_for_a_new_provider_list(self):
        from unittest.mock import patch
        fast = module('fast-check')
        names = ['claustrum-model', 'claustrum-providers', 'credentials-core', 'cortexkit-claustrum-client']
        packages = [dict(id=name, name=name,
                         manifest_path=str(self.root / 'crates' / name / 'Cargo.toml'))
                    for name in names]
        metadata = dict(packages=packages, workspace_members=names)
        folder = 'crates/claustrum-model/data/fusiform/'
        changed = [folder + 'VENDORED.md', folder + 'providers-v1.json']
        for path in changed:
            # The bytes that the release embeds must stay in the folder the selector knows.
            self.assertTrue((ROOT / path).is_file(), path)
        with patch.object(fast, 'ROOT', self.root), \
                patch.object(fast, 'output', side_effect=['\0'.join(changed) + '\0', '']):
            crates, _, _ = fast.scope('base', metadata)
        self.assertEqual(crates, ['claustrum-model', 'claustrum-providers', 'credentials-core'])

    def test_release_starts_only_on_version_tags(self):
        # Sample tags (vault-access-approval-vectors-v1) also begin with "v"; a push of one
        # must not start a release. GitHub's tag filter treats [0-9] and * like fnmatch here.
        workflow = text('.github/workflows/release.yml')
        trigger = workflow[workflow.index('\non:'):workflow.index('workflow_dispatch:')]
        patterns = re.findall(r'^\s+- "([^"]+)"$', trigger, re.MULTILINE)
        self.assertEqual(patterns, ['v[0-9]*'])
        for tag in ('v0.4.0', 'v1.0.0-rc.1'):
            self.assertTrue(fnmatch.fnmatchcase(tag, patterns[0]), tag)
        for tag in ('vault-access-approval-vectors-v1', 'vectors-v1', 'agent-policy-vectors-v1'):
            self.assertFalse(fnmatch.fnmatchcase(tag, patterns[0]), tag)

    def test_release_uses_committed_lock_without_updates(self):
        workflow = text('.github/workflows/release.yml')
        self.assertNotIn('cargo update', workflow)
        build = self.release_step('Build release binaries')['run']
        self.assertIn('build=(build --config target/release-paths.toml --locked --release)', build)
        self.assertIn('build[0]=zigbuild', build)
        self.assertIn('cargo "${build[@]}" --bin ck-claustrum --bin ck-auth', build)

    def test_release_assets_use_only_the_ancestry_checked_commit(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        prepare = workflow['jobs']['prepare']
        self.assertEqual(prepare.get('outputs', {}).get('checked_sha'), '${{ steps.checked.outputs.sha }}')
        checked = self.release_step('Refuse a commit that is not on master')
        self.assertEqual(checked['id'], 'checked')
        self.assertNotIn('if', checked)
        checkout = next(step for step in prepare['steps'] if step.get('uses', '').startswith('actions/checkout@'))
        self.assertEqual(checkout['with']['ref'], '${{ (inputs.rehearse || inputs.rehearse_publish) && github.sha || inputs.tag || github.ref }}')
        self.assertIn('git merge-base --is-ancestor "$checked_sha" origin/master', checked['run'])
        self.assertIn('echo "sha=$checked_sha" >> "$GITHUB_OUTPUT"', checked['run'])
        self.assertLess(checked['run'].index('exit 1'), checked['run'].index('echo "sha=$checked_sha"'))

        assets = workflow['jobs']['assets']
        self.assertEqual(assets['needs'], 'prepare')
        checkouts = [step for step in assets['steps'] if step.get('uses', '').startswith('actions/checkout@')]
        self.assertTrue(checkouts)
        for checkout in checkouts:
            self.assertEqual(checkout['with']['ref'], '${{ needs.prepare.outputs.checked_sha }}')
        revision = self.release_step('Resolve the built revision')
        self.assertEqual(revision['env']['CHECKED_SHA'], '${{ needs.prepare.outputs.checked_sha }}')
        build = self.release_step('Build release binaries')
        self.assertEqual(build['env']['CK_BUILD_REV'], '${{ steps.rev.outputs.sha }}')
        names = [step.get('name') for step in assets['steps']]
        self.assertLess(names.index(revision['name']), names.index(build['name']))

    def test_release_runs_serialize_by_resolved_tag_without_cancellation(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        concurrency = workflow.get('concurrency', {})
        self.assertEqual(concurrency.get('group'), 'release-${{ inputs.tag || github.ref_name }}')
        self.assertEqual(concurrency.get('cancel-in-progress'), 'false')

    def release_matrix(self):
        step = self.release_step('Define release platforms')
        output = self.root / 'matrix-output'
        output.write_text('')
        result = self.run_shell(step['run'], dict(self.env, GITHUB_OUTPUT=os.fspath(output)))
        self.assertEqual(result.returncode, 0, result.stdout)
        key, matrix = output.read_text().strip().split('=', 1)
        self.assertEqual(key, 'matrix')
        return matrix

    def rehearsal_legs(self):
        step = self.release_step('Define the legs of a rehearsal')
        self.assertEqual(step['env'], {'ASSET_MATRIX': '${{ steps.platforms.outputs.matrix }}'})
        output = self.root / 'legs-output'
        output.write_text('')
        result = self.run_shell(step['run'], dict(self.env, ASSET_MATRIX=self.release_matrix(), GITHUB_OUTPUT=os.fspath(output)))
        self.assertEqual(result.returncode, 0, result.stdout)
        key, matrix = output.read_text().strip().split('=', 1)
        self.assertEqual(key, 'matrix')
        return json.loads(matrix)['include']

    def steps_of_leg(self, leg):
        """The steps of `assets` that run for one leg of a rehearsal."""
        from test_tested_run import holds
        names = {'always()': True, 'runner.os': {'macos': 'macOS', 'ubuntu': 'Linux', 'windows': 'Windows'}[leg['runner'].split('-')[0]],
                 **{f'matrix.{name}': leg.get(name, '') for name in ('platform', 'tests', 'checks', 'arm64_host')}}
        steps = module('lib/workflow-gates').parse_workflow(
            os.fspath(ROOT / '.github/workflows/release.yml'))['jobs']['assets']['steps']
        return [step for step in steps if holds(step.get('if', 'True'), {'rehearse': True}, names=names)]

    def test_release_matrix_matches_installer_platforms(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        jobs = workflow['jobs']
        entries = json.loads(self.release_matrix())['include']
        self.assertEqual(len(entries), len(RELEASE_RUNNERS))
        self.assertEqual({entry['platform']: entry['runner'] for entry in entries}, RELEASE_RUNNERS)
        self.assertEqual({entry['platform']: entry['arm64_host'] for entry in entries if 'arm64_host' in entry}, {
            'linux-arm64': 'aarch64-unknown-linux-gnu',
            'windows-arm64': 'aarch64-pc-windows-msvc',
        })
        self.assertEqual(jobs['prepare']['outputs']['asset_matrix'], '${{ steps.platforms.outputs.matrix }}')
        # The legs of the rehearsal are the packages, unchanged, and the tests beside them.
        self.assertEqual(jobs['prepare']['outputs']['rehearsal_matrix'], '${{ steps.legs.outputs.matrix }}')
        self.assertEqual(jobs['assets']['strategy']['matrix'], '${{ fromJSON(needs.prepare.outputs.rehearsal_matrix) }}')
        self.assertEqual([leg for leg in self.rehearsal_legs() if 'platform' in leg], entries)
        self.assertEqual(jobs['assets']['strategy']['fail-fast'], 'false')
        verify = self.release_step('Verify uploaded asset names and checksums')
        self.assertEqual(verify['env']['ASSET_MATRIX'], '${{ needs.prepare.outputs.asset_matrix }}')

    def test_release_build_matrix_has_all_six_platforms(self):
        entries = json.loads(self.release_matrix())['include']
        self.assertEqual(len(entries), 6)
        self.assertIn('darwin-x64', {entry['platform'] for entry in entries})

    def test_release_archives_carry_third_party_notices_for_their_own_target(self):
        entries = json.loads(self.release_matrix())['include']
        self.assertEqual({entry['platform']: entry['notices_target'] for entry in entries}, {
            'darwin-arm64': 'aarch64-apple-darwin',
            'darwin-x64': 'x86_64-apple-darwin',
            'linux-x64': 'x86_64-unknown-linux-gnu.2.28',
            'linux-arm64': 'aarch64-unknown-linux-gnu.2.28',
            'windows-x64': 'x86_64-pc-windows-msvc',
            'windows-arm64': 'aarch64-pc-windows-msvc',
        })
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        steps = {step.get('name'): step for step in workflow['jobs']['assets']['steps']}
        names = list(steps)
        generate = steps['Generate third-party notices']
        checks = [steps[f'Check the notices in the {part} archive'] for part in ('daemon', 'CLI')]
        self.assertRegex(generate['uses'], r'^cortexkit/commons/.github/actions/third-party-notices@[0-9a-f]{40}$')
        self.assertEqual(generate['with'], {
            'manifest-paths': 'crates/credentials-module/Cargo.toml',
            'target': '${{ matrix.notices_target }}',
            'linker': '${{ matrix.notices_linker }}',
            'program-name': 'CortexKit Credential Vault',
            'output': 'target/notices/THIRD-PARTY-NOTICES.md',
        })
        inputs = {key: value for key, value in generate['with'].items() if key != 'output'}
        for check, binary in zip(checks, ('ck-claustrum', 'ck-auth')):
            self.assertEqual(check['if'], 'matrix.platform')
            self.assertEqual(check['uses'], generate['uses'])
            self.assertEqual(check['with'], {
                **inputs, 'mode': 'check', 'archive': f'dist/{binary}-${{{{ matrix.platform }}}}.zip'})
            self.assertLess(names.index(check['name']), names.index('Upload rehearsal archives'))
        self.assertLess(names.index(generate['name']), names.index('Package assets'))

    def test_release_packages_each_binary_with_the_notices(self):
        run = self.release_step('Package assets')['run']
        for name in ('target/release/ck-claustrum', 'target/release/ck-auth',
                     'target/notices/THIRD-PARTY-NOTICES.md'):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
        result = self.run_shell(run, dict(self.env, RUNNER_OS='Linux', PLATFORM='linux-x64',
                                          RELEASE_DIR='target/release'), cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        dist = self.root / 'dist'
        self.assertEqual(sorted(path.name for path in dist.iterdir()), sorted(
            f'{binary}-linux-x64.zip{suffix}' for binary in ('ck-auth', 'ck-claustrum') for suffix in ('', '.sha256')))
        for binary in ('ck-auth', 'ck-claustrum'):
            with zipfile.ZipFile(dist / f'{binary}-linux-x64.zip') as archive:
                self.assertEqual({name: archive.read(name).decode() for name in archive.namelist()}, {
                    binary: f'target/release/{binary}',
                    'THIRD-PARTY-NOTICES.md': 'target/notices/THIRD-PARTY-NOTICES.md'})

        (self.root / 'scripts').mkdir()
        shutil.copyfile(ROOT / 'scripts/tested-run.py', self.root / 'scripts/tested-run.py')
        check = self.release_step('Verify the platform package inventory')
        env = dict(self.env, PLATFORM='linux-x64')
        result = self.run_shell(check['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        (dist / CAUSES).write_bytes(CAUSES_BYTES)
        result = self.run_shell(check['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f'unexpected {CAUSES}', result.stdout)
        (dist / CAUSES).unlink()

        path = dist / 'ck-auth-linux-x64.zip'
        original = path.read_bytes()
        for name in (CAUSES, CAUSES + '.sha256'):
            with self.subTest(name=name):
                path.write_bytes(original)
                with zipfile.ZipFile(path, 'a') as archive:
                    archive.writestr(f'package/{name}', CAUSES_BYTES)
                result = self.run_shell(check['run'], env, cwd=self.root)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f'contains package/{name}, which belongs beside the ZIPs', result.stdout)

    def test_release_pins_linux_tool_archives_and_checks_before_extracting(self):
        entries = json.loads(self.release_matrix())['include']
        fields = ('rust_target', 'zig_sha256', 'zigbuild_sha256')
        self.assertEqual({entry['platform']: tuple(entry.get(field) for field in fields)
                          for entry in entries if any(field in entry for field in fields)}, {
            'linux-x64': ('x86_64-unknown-linux-gnu',
                          '02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239',
                          'c636e4f72b6f40a40ddf0414c8c6056f78b87eea3be0edf01f08d65fa028a373'),
            'linux-arm64': ('aarch64-unknown-linux-gnu',
                            '958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f',
                            '5917d5416884cba0f23c2653016f7f2df2ec04e74eb6b259598fecc066f8c429'),
             'darwin-x64': ('x86_64-apple-darwin', None, None),
        })
        install = self.release_step('Install Zig and cargo-zigbuild')
        self.assertEqual(install['if'], "matrix.platform && runner.os == 'Linux'")
        self.assertEqual(install['shell'], 'bash')
        self.assertEqual(install['env'], {
            'ZIG_VERSION': '0.15.2', 'CARGO_ZIGBUILD_VERSION': '0.23.0',
            'ZIG_SHA256': '${{ matrix.zig_sha256 }}',
            'CARGO_ZIGBUILD_SHA256': '${{ matrix.zigbuild_sha256 }}',
        })
        run = install['run']
        checksum = ('sha256sum --check <<EOF\n$ZIG_SHA256  $zig.tar.xz\n'
                    '$CARGO_ZIGBUILD_SHA256  $zigbuild.tar.xz\nEOF')
        self.assertLess(run.index(checksum), run.index('tar -xJf'))
        self.assertIn('https://ziglang.org/download/$ZIG_VERSION/$zig.tar.xz', run)
        self.assertIn('https://github.com/rust-cross/cargo-zigbuild/releases/download/v$CARGO_ZIGBUILD_VERSION/$zigbuild.tar.xz', run)

    def test_release_build_selects_linux_glibc_and_intel_macos_targets(self):
        build = self.release_step('Build release binaries')
        entries = json.loads(self.release_matrix())['include']
        self.executable('cargo', 'printf "%s\\n" "$@" "CFLAGS=$CFLAGS" "MIN=${MACOSX_DEPLOYMENT_TARGET:-}"')
        # aws-lc doesn't remove its folder from its C code itself on Windows.
        c_flags = {'windows-x64': '-d1trimfile:/cargo-home',
                   'windows-arm64': '-Xclang -fmacro-prefix-map=/cargo-home='}
        self.executable('rustc', 'if [ "$1" = --print ]; then echo /toolchain; else echo "host: $TEST_HOST"; fi')
        for entry in entries:
            platform = entry['platform']
            os_name = {'linux': 'Linux', 'darwin': 'macOS', 'windows': 'Windows'}[platform.split('-')[0]]
            target = entry.get('rust_target', '')
            with self.subTest(platform=platform):
                host = 'aarch64-apple-darwin' if os_name == 'macOS' else entry['notices_target'].removesuffix('.2.28')
                result = self.run_shell(build['run'], dict(self.env, RUNNER_OS=os_name, RUST_TARGET=target,
                                                               CARGO_HOME='/cargo-home', CFLAGS='', TEST_HOST=host))
                self.assertEqual(result.returncode, 0, result.stdout)
                config = ['--config', 'target/release-paths.toml']
                # Without the static runtime the Windows programs need Microsoft's installed.
                written = (ROOT / config[1]).read_text()
                self.assertEqual('+crt-static' in written, os_name == 'Windows')
                self.assertIn('--remap-path-prefix=/toolchain=/rust', written)
                self.assertIn(f'[target.{target or host}]', written)
                expected = ['zigbuild', *config, '--locked', '--release', '--target', f'{target}.2.28'] if os_name == 'Linux' else ['build', *config, '--locked', '--release']
                if platform == 'darwin-x64':
                    expected += ['--target', 'x86_64-apple-darwin']
                self.assertEqual(result.stdout.splitlines(), expected + [
                    '--bin', 'ck-claustrum', '--bin', 'ck-auth', 'CFLAGS=' + c_flags.get(platform, ''),
                    'MIN=' + ('15.0' if os_name == 'macOS' else '')])

        install = self.release_step('Install the Intel macOS Rust target')
        self.assertEqual(install['if'], "matrix.platform == 'darwin-x64'")
        self.assertEqual(install['run'].strip(), 'rustup target add x86_64-apple-darwin')

    def test_release_checks_both_linux_binaries_before_any_asset_upload(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        assets = workflow['jobs']['assets']
        self.assertEqual(assets['env']['RUST_TARGET'], '${{ matrix.rust_target }}')
        self.assertEqual(assets['env']['RELEASE_DIR'],
                         "${{ matrix.rust_target && format('target/{0}/release', matrix.rust_target) || 'target/release' }}")
        steps = {step.get('name'): step for step in assets['steps']}
        names = list(steps)
        check = steps['Check Linux glibc requirements']
        self.assertEqual(check['if'], "matrix.platform && runner.os == 'Linux'")
        self.assertNotIn('continue-on-error', check)
        self.assertNotIn('continue-on-error', assets)
        self.assertEqual(check['run'].strip(),
                         'python3 scripts/check-release-glibc.py "$RELEASE_DIR/ck-claustrum" "$RELEASE_DIR/ck-auth"')
        self.assertIn('cp "$RELEASE_DIR/$b$ext" "$out/$b$ext"', steps['Package assets']['run'])
        self.assertLess(names.index('Install Zig and cargo-zigbuild'), names.index('Build release binaries'))
        self.assertLess(names.index('Build release binaries'), names.index(check['name']))
        for step in ('Package assets', 'Upload rehearsal archives'):
            self.assertLess(names.index(check['name']), names.index(step))

    def prepare_macos_release(self):
        source = self.root / 'source'
        source.mkdir()
        for binary in ('ck-claustrum', 'ck-auth'):
            program = source / binary
            program.write_text('release bytes for ' + binary)
            program.chmod(0o755)
        notices = self.root / 'THIRD-PARTY-NOTICES.md'
        notices.write_text('third-party notices\n')
        runner_temp = self.root / 'runner-temp'
        runner_temp.mkdir()
        key = self.root / 'notary-key.p8'
        key.write_text('test-private-key')
        key.chmod(0o600)
        env = dict(self.env,
                   RUNNER_TEMP=os.fspath(runner_temp),
                   APP_STORE_CONNECT_API_KEY_PATH=os.fspath(key),
                   APP_STORE_CONNECT_API_KEY_ID='test-key-id',
                   APP_STORE_CONNECT_API_ISSUER_ID='test-issuer-id',
                   TRACE=os.fspath(self.root / 'trace'))

        self.executable('lipo', '''
[[ "$1" == -archs && -f "$2" ]] || exit 99
case "$2" in
  */ck-claustrum) echo "${STUB_DAEMON_ARCH:-${STUB_ARCH:-arm64}}" ;;
  */ck-auth) echo "${STUB_CLI_ARCH:-${STUB_ARCH:-arm64}}" ;;
  *) exit 99 ;;
esac
''')
        self.executable('otool', '''
echo "$2:"
printf '\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1.0.0)\n'
printf '\t%s (compatibility version 1.0.0, current version 1.0.0)\n' "${STUB_LIBRARY:-/System/Library/Frameworks/Security.framework/Versions/A/Security}"
''')
        self.executable('vtool', '''
[[ "$1" == -show-build && -f "$2" ]] || exit 99
printf 'Load command 9\n      cmd LC_BUILD_VERSION\n platform %s\n    minos %s\n' "${STUB_PLATFORM:-MACOS}" "${STUB_MINIMUM:-15.0}"
''')
        self.executable('security', '''
record() { printf '%s' "$1" >> "$TRACE"; shift; printf ' <%s>' "$@" >> "$TRACE"; echo >> "$TRACE"; }
record security "$@"
[ "${1:-}" = find-identity ] || exit 99
case "${STUB_IDENTITIES:-one}" in
  none) echo '     0 valid identities found' ;;
  two)
    echo '  1) AAAA "Developer ID Application: CortexKit One (TEAM1)"'
    echo '  2) BBBB "Developer ID Application: CortexKit Two (TEAM2)"' ;;
  *) echo '  1) AAAA "Developer ID Application: CortexKit (TEAM123)"' ;;
esac
''')
        self.executable('codesign', '''
record() { printf '%s' "$1" >> "$TRACE"; shift; printf ' <%s>' "$@" >> "$TRACE"; echo >> "$TRACE"; }
record codesign "$@"
for program; do :; done
case "${1:-}" in
  --force)
    [ "${STUB_SIGN_FAILURE:-}" != 1 ] || { echo 'stub signing failure' >&2; exit 1; }
    ;;
  --verify)
    if [ "${STUB_FINAL_STRICT:-}" = 1 ] && [[ "$program" == "$RUNNER_TEMP/"* ]]; then
      echo 'stub strict verification failure' >&2
      exit 1
    fi
    if [[ "$*" == *'--check-notarization --test-requirement==notarized'* ]]; then
      [ -f "$program.quarantine" ] || { echo 'quarantine was not set' >&2; exit 1; }
      [ "${STUB_NOTARIZED_CHECK:-}" != fail ] || { echo 'stub: not notarized' >&2; exit 1; }
    fi
    ;;
  -dvvv)
    mode="${STUB_SIGNATURE:-ok}"
    if [[ "$program" == "$RUNNER_TEMP/"* ]] && [ -n "${STUB_FINAL_SIGNATURE:-}" ]; then
      mode="$STUB_FINAL_SIGNATURE"
    fi
    identifier="$(basename "$program")"
    [ "$mode" != wrong-identifier ] || identifier=wrong-identifier
    flags='flags=0x10000(runtime)'
    [ "$mode" != no-runtime ] || flags='flags=0x0'
    authority='Authority=Developer ID Application: CortexKit (TEAM123)'
    [ "$mode" != no-authority ] || authority='Authority=Apple Development: Test Only'
    team=TEAM123
    [ "$mode" != no-team ] || team='not set'
    {
      echo "Executable=$program"
      echo "Identifier=$identifier"
      echo "CodeDirectory v=20500 size=1234 $flags"
      echo "$authority"
      echo "TeamIdentifier=$team"
    } >&2
    [ "$mode" = no-timestamp ] || echo 'Timestamp=1 Jan 2026 at 00:00:00' >&2
    ;;
  -d)
    [ "${STUB_ENTITLEMENTS:-}" != 1 ] || echo '<dict><key>com.apple.security.cs.allow-jit</key></dict>'
    ;;
  *) exit 99 ;;
esac
''')
        self.executable('xattr', '''
printf 'xattr' >> "$TRACE"; printf ' <%s>' "$@" >> "$TRACE"; echo >> "$TRACE"
for program; do :; done
: > "$program.quarantine"
''')
        self.executable('xcrun', '''
record() { printf '%s' "$1" >> "$TRACE"; shift; printf ' <%s>' "$@" >> "$TRACE"; echo >> "$TRACE"; }
record xcrun "$@"
if [ "${1:-} ${2:-}" = 'notarytool submit' ]; then
  archive="$3"
  python3 -c 'import hashlib, pathlib, sys; archive = pathlib.Path(sys.argv[1]); print(archive.name, hashlib.sha256(archive.read_bytes()).hexdigest(), file=open(sys.argv[2], "a"))' \
    "$archive" "$HOME/submitted-digests"
  status="${STUB_NOTARY_STATUS:-Accepted}"
  submission="submission-$(basename "$archive" .zip)"
  python3 -c 'import json, sys; print(json.dumps(dict(id=sys.argv[1], status=sys.argv[2], message="stub response")))' "$submission" "$status"
  [ "${STUB_SUBMIT_FAIL:-}" != 1 ] || exit 1
elif [ "${1:-} ${2:-}" = 'notarytool log' ]; then
  echo "Apple notary log for $3"
else
  exit 99
fi
''')
        return env

    def run_macos_release(self, env, target='darwin-arm64'):
        arguments = [ROOT / 'scripts/macos-sign-notarize.sh', self.root / 'source', self.root / 'dist',
                     target, self.root / 'THIRD-PARTY-NOTICES.md', 'ck-claustrum', 'ck-auth']
        command = 'bash ' + ' '.join(repr(os.fspath(argument)) for argument in arguments)
        return self.run_shell(command, env, cwd=self.root)

    def test_macos_release_signs_notarizes_and_checksums_the_same_zip_bytes(self):
        env = self.prepare_macos_release()
        for platform, arch in (('darwin-arm64', 'arm64'), ('darwin-x64', 'x86_64')):
            with self.subTest(platform=platform):
                self.assert_macos_signing_for_platform(dict(env, STUB_ARCH=arch), platform)
                shutil.rmtree(self.root / 'dist')
                (self.root / 'trace').unlink()

    def assert_macos_signing_for_platform(self, env, platform):
        result = self.run_macos_release(env, platform)
        self.assertEqual(result.returncode, 0, result.stdout)
        dist = self.root / 'dist'
        expected = [f'{binary}-{platform}.zip{suffix}'
                    for binary in ('ck-auth', 'ck-claustrum') for suffix in ('', '.sha256')]
        self.assertEqual(sorted(path.name for path in dist.iterdir()), sorted(expected))
        submitted = dict(line.split(' ', 1) for line in (self.root / 'submitted-digests').read_text().splitlines())
        for binary in ('ck-claustrum', 'ck-auth'):
            archive = dist / f'{binary}-{platform}.zip'
            payload = archive.read_bytes()
            digest = hashlib.sha256(payload).hexdigest()
            self.assertEqual(submitted[archive.name], digest)
            self.assertEqual((dist / (archive.name + '.sha256')).read_text(), f'{digest}  {archive.name}\n')
            with zipfile.ZipFile(archive) as zipped:
                self.assertEqual(zipped.read(binary), (self.root / 'source' / binary).read_bytes())
                self.assertEqual(zipped.read('THIRD-PARTY-NOTICES.md'), b'third-party notices\n')

        trace = (self.root / 'trace').read_text()
        self.assertEqual(trace.count('xcrun <notarytool> <submit>'), 2)
        self.assertEqual(trace.count('codesign <--verify> <--strict> <--check-notarization> <--test-requirement==notarized>'), 2)
        for binary in ('ck-claustrum', 'ck-auth'):
            self.assertIn(f'codesign <--force> <--options> <runtime> <--timestamp> <--sign> '
                          f'<Developer ID Application: CortexKit (TEAM123)> <--identifier> <{binary}>', trace)
            check = next(line for line in trace.splitlines()
                         if line.startswith('codesign <--verify> <--strict> <--check-notarization> <--test-requirement==notarized>') and line.endswith(f'/{binary}>'))
            self.assertIn(os.fspath(self.root / 'runner-temp'), check)
            quarantine = next(line for line in trace.splitlines()
                              if line.startswith('xattr <-w> <com.apple.quarantine>') and line.endswith(f'/{binary}>'))
            self.assertLess(trace.index(quarantine), trace.index(check))
        self.assertNotIn('test-private-key', result.stdout)
        self.assertNotIn('test-private-key', trace)

    def test_macos_release_refuses_either_wrong_processor_before_signing(self):
        env = self.prepare_macos_release()
        for platform, wanted, other in (('darwin-arm64', 'arm64', 'x86_64'), ('darwin-x64', 'x86_64', 'arm64')):
            for variable, program in (('STUB_DAEMON_ARCH', 'ck-claustrum'), ('STUB_CLI_ARCH', 'ck-auth')):
                for arch in (other, 'arm64 x86_64'):
                    with self.subTest(platform=platform, program=program, arch=arch):
                        result = self.run_macos_release(dict(env, STUB_ARCH=wanted, **{variable: arch}), platform)
                        self.assertEqual(result.returncode, 1, result.stdout)
                        self.assertIn(f"{program} has architecture '{arch}'; {platform} requires exactly '{wanted}'", result.stdout)
        self.assertFalse((self.root / 'trace').exists(), 'no release signing or notarization may start')
        self.assertFalse((self.root / 'dist').exists())
        result = self.run_macos_release(env, 'linux-x64')
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('not a macOS release target: linux-x64', result.stdout)

    def test_macos_release_checks_the_deployment_floor_for_both_processors(self):
        env = self.prepare_macos_release()
        for platform, arch in (('darwin-arm64', 'arm64'), ('darwin-x64', 'x86_64')):
            for overrides in ({'STUB_MINIMUM': '15.1'}, {'STUB_PLATFORM': 'IOS'}, {'STUB_MINIMUM': 'unknown'}):
                with self.subTest(platform=platform, overrides=overrides):
                    result = self.run_macos_release(dict(env, STUB_ARCH=arch, **overrides), platform)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn('must target macOS 15.0', result.stdout)
        self.assertFalse((self.root / 'trace').exists())

    def test_macos_release_refuses_a_library_from_outside_macos(self):
        env = self.prepare_macos_release()
        for library in ('/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib', '/usr/local/lib/libz.dylib', '@rpath/libx.dylib'):
            with self.subTest(library=library):
                result = self.run_macos_release(dict(env, STUB_LIBRARY=library))
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(library, result.stdout)
        self.assertFalse((self.root / 'trace').exists(), 'no release signing or notarization may start')

    def test_downloaded_macos_command_is_verified_without_signing_credentials(self):
        env = self.prepare_macos_release()
        archive = self.root / 'downloaded.zip'
        with zipfile.ZipFile(archive, 'w') as package:
            package.write(self.root / 'source/ck-auth', 'ck-auth')
        command = f'bash "{ROOT / "scripts/macos-sign-notarize.sh"}" --verify-only "{archive}" ck-auth'
        env = {key: value for key, value in env.items() if not key.startswith('APP_STORE_CONNECT_')}
        self.assertEqual(self.run_shell(command, env).returncode, 0)
        result = self.run_shell(command, dict(env, STUB_NOTARIZED_CHECK='fail'))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('Apple did not confirm notarization', result.stdout)
        trace = (self.root / 'trace').read_text()
        self.assertIn('codesign <--verify> <--strict> <--check-notarization>', trace)
        self.assertNotIn('security', trace)
        self.assertNotIn('xcrun', trace)
        self.assertNotIn('codesign <--force>', trace)

    def test_macos_release_requires_secrets_and_exactly_one_developer_identity(self):
        env = self.prepare_macos_release()
        for variable, message in (
                ('APP_STORE_CONNECT_API_KEY_PATH', 'missing App Store Connect API key file'),
                ('APP_STORE_CONNECT_API_KEY_ID', 'missing App Store Connect API key ID'),
                ('APP_STORE_CONNECT_API_ISSUER_ID', 'missing App Store Connect API issuer ID')):
            with self.subTest(missing=variable):
                broken = dict(env)
                broken.pop(variable)
                result = self.run_macos_release(broken)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stdout)

        broken = dict(env, APP_STORE_CONNECT_API_KEY_PATH=os.fspath(self.root / 'absent-key.p8'))
        result = self.run_macos_release(broken)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('API key file is not readable', result.stdout)

        for count in ('none', 'two'):
            with self.subTest(identities=count):
                result = self.run_macos_release(dict(env, STUB_IDENTITIES=count))
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn('exactly one valid Developer ID Application signing identity', result.stdout)
        self.assertFalse((self.root / 'dist').exists())

    def test_macos_release_refuses_bad_signatures_before_packing(self):
        env = self.prepare_macos_release()
        cases = (
            ({'STUB_SIGNATURE': 'wrong-identifier'}, 'signed under the wrong identifier'),
            ({'STUB_SIGNATURE': 'no-runtime'}, 'without the hardened runtime'),
            ({'STUB_SIGNATURE': 'no-authority'}, 'lacks Developer ID Application authority'),
            ({'STUB_SIGNATURE': 'no-team'}, 'does not carry one Developer ID Team ID'),
            ({'STUB_SIGNATURE': 'no-timestamp'}, 'lacks a secure signature timestamp'),
            ({'STUB_ENTITLEMENTS': '1'}, 'must carry no entitlements'),
        )
        for overrides, message in cases:
            with self.subTest(message=message):
                result = self.run_macos_release(dict(env, **overrides))
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stdout)
                self.assertFalse((self.root / 'dist').exists())

    def test_macos_release_prints_apples_log_and_refuses_a_rejected_zip(self):
        env = self.prepare_macos_release()
        result = self.run_macos_release(dict(env, STUB_NOTARY_STATUS='Invalid'))
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('notarization was not accepted', result.stdout)
        self.assertIn('status: Invalid', result.stdout)
        self.assertIn('Apple notary log for submission-ck-claustrum-darwin-arm64', result.stdout)
        self.assertIn('xcrun <notarytool> <log> <submission-ck-claustrum-darwin-arm64>',
                      (self.root / 'trace').read_text())
        self.assertFalse(list((self.root / 'dist').glob('*.sha256')))

    def test_macos_release_refuses_a_bad_program_from_the_finished_zip(self):
        env = self.prepare_macos_release()
        cases = (
            ({'STUB_FINAL_STRICT': '1'}, 'stub strict verification failure'),
            ({'STUB_FINAL_SIGNATURE': 'no-authority'}, 'lacks Developer ID Application authority'),
            ({'STUB_FINAL_SIGNATURE': 'no-team'}, 'does not carry one Developer ID Team ID'),
            ({'STUB_NOTARIZED_CHECK': 'fail'}, 'stub: not notarized'),
        )
        for overrides, message in cases:
            with self.subTest(message=message):
                shutil.rmtree(self.root / 'dist', ignore_errors=True)
                for path in (self.root / 'runner-temp').glob('claustrum-notarization.*'):
                    shutil.rmtree(path)
                result = self.run_macos_release(dict(env, **overrides))
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stdout)
                self.assertFalse(list((self.root / 'dist').glob('*.sha256')))

    def test_release_macos_notarizes_before_checksum_and_upload(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        assets = workflow['jobs']['assets']
        steps = {step.get('name'): step for step in assets['steps']}
        names = list(steps)
        imported = steps['Import Developer ID certificate']
        key = steps['Write the App Store Connect key']
        signed = steps['Sign, package, notarize and verify the macOS command']
        app = steps['Make the macOS app of the vault']
        checked = steps['Check the macOS app in its finished ZIP']
        arch_check = steps['Check both macOS release binaries before signing']
        placed = steps['Put the macOS app beside the other assets']
        cleanup = steps['Remove signing credentials']

        self.assertEqual(imported['if'], "runner.os == 'macOS'")
        self.assertEqual(set(imported['env']), {
            'DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64',
            'DEVELOPER_ID_APPLICATION_CERTIFICATE_PASSWORD',
        })
        for variable, message in (
                ('DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64', 'missing Developer ID certificate'),
                ('DEVELOPER_ID_APPLICATION_CERTIFICATE_PASSWORD', 'missing Developer ID certificate password')):
            self.assertIn('"${' + variable + ':?' + message + '}"', imported['run'])
        self.assertIn('security import "$CERTIFICATE_PATH" -k "$keychain"', imported['run'])
        self.assertIn('security set-key-partition-list', imported['run'])

        mac_lane = (imported, key, signed, app, checked, placed)
        for step in mac_lane:
            self.assertEqual(step['if'], "runner.os == 'macOS'")
            self.assertNotIn('continue-on-error', step)
        self.assertEqual(arch_check['if'], "runner.os == 'macOS'")
        self.assertEqual(arch_check['env'], {'PLATFORM': '${{ matrix.platform }}'})
        self.assertEqual(arch_check['run'], 'bash scripts/check-release-macos.sh "$PLATFORM" '
                                           '"$RELEASE_DIR/ck-claustrum" "$RELEASE_DIR/ck-auth"')
        self.assertEqual(key['env'], {'APP_STORE_CONNECT_API_KEY': '${{ secrets.APP_STORE_CONNECT_API_KEY }}'})
        self.assertEqual(signed['env'], {
            'APP_STORE_CONNECT_API_KEY_PATH': '${{ runner.temp }}/notary-key.p8',
            'APP_STORE_CONNECT_API_KEY_ID': '${{ secrets.APP_STORE_CONNECT_API_KEY_ID }}',
            'APP_STORE_CONNECT_API_ISSUER_ID': '${{ secrets.APP_STORE_CONNECT_API_ISSUER_ID }}',
            'PLATFORM': '${{ matrix.platform }}',
        })
        self.assertIn(': "${APP_STORE_CONNECT_API_KEY:?missing App Store Connect API key}"', key['run'])
        self.assertEqual(signed['run'], 'bash scripts/macos-sign-notarize.sh "$RELEASE_DIR" dist "$PLATFORM" '
                                        'target/notices/THIRD-PARTY-NOTICES.md ck-auth')
        # The app is signed with the certificate, notarized, and checked as a finished ZIP.
        self.assertRegex(app['uses'], r'^cortexkit/commons/\.github/actions/macos-module-app@[0-9a-f]{40}$')
        app_uses = [step['uses'] for job in workflow['jobs'].values() for step in job['steps']
                    if step.get('uses', '').startswith('cortexkit/commons/.github/actions/macos-module-app@')]
        self.assertEqual(app_uses, [app['uses']] * 3)
        self.assertEqual(app['with'], {
            'module-id': 'claustrum',
            'program': '${{ env.RELEASE_DIR }}/ck-claustrum',
            'version': '${{ needs.prepare.outputs.version }}',
            'notices': 'target/notices/THIRD-PARTY-NOTICES.md',
            'api-key-path': '${{ runner.temp }}/notary-key.p8',
            'api-key-id': '${{ secrets.APP_STORE_CONNECT_API_KEY_ID }}',
            'api-issuer-id': '${{ secrets.APP_STORE_CONNECT_API_ISSUER_ID }}',
        })
        self.assertEqual(checked['with'], {
            'mode': 'check',
            'module-id': 'claustrum',
            'archive': '${{ steps.app.outputs.archive }}',
            'version': '${{ needs.prepare.outputs.version }}',
            'notices': 'target/notices/THIRD-PARTY-NOTICES.md',
            'team-id': '5R5846NBPW',
        })
        self.assertEqual(steps['Package assets']['if'], "matrix.platform && runner.os != 'macOS'")

        # An ad hoc package cannot bypass the signing lane through the old
        # cross-platform packing step.
        self.assertNotIn('--sign -', signed['run'])
        self.assertLess(names.index('Build release binaries'), names.index(arch_check['name']))
        self.assertLess(names.index(arch_check['name']), names.index(imported['name']))
        self.assertLess(names.index(imported['name']), names.index('Generate third-party notices'))
        self.assertLess(names.index('Generate third-party notices'), names.index(key['name']))
        lane = [names.index(step['name']) for step in mac_lane]
        self.assertEqual(lane, sorted(lane))
        for step in (placed, cleanup):
            self.assertLess(names.index(step['name']), names.index('Upload rehearsal archives'))

        self.assertEqual(cleanup['if'], "always() && runner.os == 'macOS'")
        self.assertIn('rm -f "$RUNNER_TEMP/developer-id.p12" "$RUNNER_TEMP/notary-key.p8"', cleanup['run'])
        self.assertIn('security delete-keychain "$keychain"', cleanup['run'])

        source = text('scripts/macos-sign-notarize.sh')
        self.assertNotIn('--sign -', source)
        execution = source[source.index('# Pin the identifiers'):]
        self.assertLess(execution.index('codesign --force --options runtime --timestamp'),
                        execution.index('zip -q "$name.zip"'))
        self.assertLess(execution.index('zip -q "$name.zip"'), execution.index('notarize "$archive"'))
        self.assertLess(execution.index('notarize "$archive"'), execution.index('shasum -a 256'))
        self.assertIn('codesign --verify --strict --check-notarization --test-requirement="=notarized" "$program"', source)
        self.assertIn("xattr -w com.apple.quarantine", source)
        self.assertNotIn('stapler staple', source)

    def test_intel_proof_checks_downloaded_signed_programs_on_the_native_runner(self):
        jobs = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))['jobs']
        proof = jobs['intel_proof']
        self.assertEqual(proof['name'], 'Verify Intel macOS packages and tests')
        self.assertEqual(proof['runs-on'], 'macos-15-intel')
        self.assertEqual(proof['needs'], ['prepare', 'assets'])
        self.assertEqual(proof['if'], 'inputs.rehearse')
        self.assertNotIn('secrets.', json.dumps(proof))
        steps = {step.get('name'): step for step in proof['steps']}
        download = steps['Download the finished Intel packages']
        self.assertTrue(download['uses'].startswith('actions/download-artifact@'))
        self.assertEqual(download['with'], {'name': 'rehearsal-darwin-x64', 'path': 'claustrum/dist'})
        lane = ('Download the finished Intel packages', 'Verify the Intel runner',
                'Check the downloaded Intel ZIPs and checksums',
                'Check the downloaded Intel app signature and notarization',
                'Check the downloaded Intel command signature and notarization',
                'Start both packaged programs natively')
        self.assertEqual(sorted(lane, key=list(steps).index), list(lane))
        for name in lane:
            self.assertNotIn('if', steps[name])
            self.assertNotIn('continue-on-error', steps[name])
        self.assertEqual(steps[lane[3]]['with']['mode'], 'check')
        self.assertEqual(steps[lane[3]]['with']['archive'], 'claustrum/dist/ck-claustrum-darwin-x64.zip')
        self.assertEqual(steps[lane[4]]['run'],
                         'bash scripts/macos-sign-notarize.sh --verify-only dist/ck-auth-darwin-x64.zip ck-auth')
        self.assertIn('scripts/verify-packaged-programs.sh dist', steps[lane[5]]['run'])

    def test_release_secret_expansions_refuse_before_touching_apple_tools(self):
        imported = self.release_step('Import Developer ID certificate')
        for certificate, password, message in (
                ('', 'password', 'missing Developer ID certificate'),
                ('Y2VydGlmaWNhdGU=', '', 'missing Developer ID certificate password')):
            with self.subTest(message=message):
                env = dict(self.env, RUNNER_TEMP=os.fspath(self.root),
                           DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64=certificate,
                           DEVELOPER_ID_APPLICATION_CERTIFICATE_PASSWORD=password)
                result = self.run_shell(imported['run'], env, cwd=self.root)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stdout)
        self.assertFalse((self.root / 'developer-id.p12').exists())

        key = self.release_step('Write the App Store Connect key')
        env = dict(self.env, RUNNER_TEMP=os.fspath(self.root), APP_STORE_CONNECT_API_KEY='')
        result = self.run_shell(key['run'], env, cwd=self.root)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('missing App Store Connect API key', result.stdout)
        self.assertFalse((self.root / 'notary-key.p8').exists())

    def test_release_rehearsal_cannot_touch_github_releases(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        inputs = workflow['on']['workflow_dispatch']['inputs']
        self.assertEqual(inputs['tag']['required'], 'false')
        self.assertEqual(inputs['rehearse']['type'], 'boolean')
        self.assertEqual(inputs['rehearse']['default'], 'false')
        self.assertNotIn('notes', inputs)

        jobs = workflow['jobs']
        not_rehearsal = '${{ !inputs.rehearse }}'
        real_only = '${{ !inputs.rehearse && !inputs.rehearse_publish }}'
        release_steps = [step for job in jobs.values() for step in job['steps']
                         if re.search(r'\bgh\s+release\b', step.get('run', ''))]
        self.assertEqual({step['name'] for step in release_steps}, {
            'Refuse to replace a published release', 'Create or update the draft release',
            'Upload the tested packages to the release',
            'Download draft release assets', 'Undraft the release',
        })
        for step in release_steps:
            with self.subTest(step=step['name']):
                # The refusal only looks at a release, so a trial of publishing runs it too.
                reads_only = step['name'] == 'Refuse to replace a published release'
                self.assertEqual(step['if'], not_rehearsal if reads_only else real_only)
        self.assertEqual(jobs['publish']['needs'], 'verify')
        self.assertEqual(jobs['verify']['needs'], ['prepare', 'assets', 'intel_proof', 'module_page', 'tested_packages'])
        self.assertEqual(set(jobs), {*jobs['verify']['needs'], 'verify', 'publish'})

        steps = {step.get('name'): step for job in jobs.values() for step in job['steps']}
        for name in ('Generate release manifest', 'Resolve the crate version',
                     'Require the checked causes source', 'Require the module documentation page',
                     'Package module page and checksum',
                     'Verify uploaded asset names and checksums',
                     "Write the release's title and text"):
            self.assertNotIn('if', steps[name], name)
        for name in ('Build release binaries', 'Verify the platform package inventory'):
            self.assertEqual(steps[name]['if'], 'matrix.platform', name)
        self.assertEqual(steps['Verify packaged versions and revisions']['if'],
                         "matrix.platform && matrix.platform != 'darwin-x64'")
        # The shared packager still runs in every non-macOS rehearsal. macOS uses
        # its signing, notarization and packaging lane.
        self.assertEqual(steps['Package assets']['if'], "matrix.platform && runner.os != 'macOS'")
        self.assertEqual(steps['Refuse a tag that disagrees with the crate version']['if'], not_rehearsal)
        for name, artifact_name, path in (
                ('Upload rehearsal manifest', 'rehearsal-manifest', 'release-manifest.json'),
                ('Upload rehearsal release text', 'rehearsal-release-text', 'release-text'),
                ('Upload rehearsal archives', 'rehearsal-${{ matrix.platform }}', 'dist/')):
            upload = steps[name]
            # A test leg beside the packages has no archives.
            self.assertEqual(upload['if'], 'inputs.rehearse' + (' && matrix.platform' if path == 'dist/' else ''))
            self.assertTrue(upload['uses'].startswith('actions/upload-artifact@'))
            self.assertEqual(upload['with']['name'], artifact_name)
            self.assertEqual(upload['with']['path'], path)
            self.assertEqual(upload['with']['if-no-files-found'], 'error')
        upload = steps['Upload rehearsal module page']
        self.assertEqual(upload['if'], 'inputs.rehearse')
        self.assertTrue(upload['uses'].startswith('actions/upload-artifact@'))
        self.assertEqual(upload['with']['name'], 'rehearsal-module-page')
        self.assertEqual(upload['with']['path'].splitlines(), ['module-claustrum.md', 'module-claustrum.md.sha256'])
        self.assertEqual(upload['with']['if-no-files-found'], 'error')
        download = steps['Download rehearsal artifacts']
        self.assertEqual(download['if'], 'inputs.rehearse')
        self.assertTrue(download['uses'].startswith('actions/download-artifact@'))
        self.assertEqual(download['with']['path'], 'rehearsal-artifacts')
        self.assertNotEqual(download['with'].get('merge-multiple'), 'true')
        # The rehearsal release text artifact shares the rehearsal- prefix but holds
        # prose, not release assets; verify's download must leave it out of ASSET_DIR.
        pattern = download['with']['pattern']
        self.assertTrue(artifact_pattern_matches('rehearsal-*', 'rehearsal-release-text'))
        self.assertFalse(artifact_pattern_matches(pattern, 'rehearsal-release-text'))
        expected_downloads = ['rehearsal-manifest', 'rehearsal-module-page', 'rehearsal-causes'] + [
            f'rehearsal-{platform}' for platform in RELEASE_RUNNERS]
        for artifact_name in expected_downloads:
            self.assertTrue(artifact_pattern_matches(pattern, artifact_name), artifact_name)
            trial = steps['Download the tested packages in place of a draft']['with']['pattern']
            self.assertTrue(artifact_pattern_matches(trial, artifact_name), artifact_name)

    def test_every_leg_of_a_rehearsal_only_builds_a_package_or_only_tests(self):
        assets = module('lib/workflow-gates').parse_workflow(
            os.fspath(ROOT / '.github/workflows/release.yml'))['jobs']['assets']
        # One failed or cancelled leg makes the job's result something else than success,
        # which is what `verify` asks for. A leg that may fail would undo that.
        self.assertNotIn('continue-on-error', json.dumps(assets))
        legs = self.rehearsal_legs()
        labels = [step.get('name') or step['uses'].split('@')[0] for step in assets['steps']]
        packaging = set(labels[labels.index('Install Zig and cargo-zigbuild'):])
        for leg in legs:
            steps = self.steps_of_leg(leg)
            names = {step.get('name') for step in steps}
            with self.subTest(leg=leg.get('platform') or leg['label']):
                self.assertNotEqual('platform' in leg, 'tests' in leg)
                if 'platform' in leg:
                    # What people install comes from a runner that did nothing but build it,
                    # and no other run can have left something in a cache it reads.
                    for step in steps:
                        # setup-bun restores Bun itself from GitHub's cache.
                        self.assertNotRegex(step.get('uses', ''), r'cache|setup-bun|setup-node')
                        self.assertFalse([key for key in step.get('with', {}) if 'cache' in key])
                        self.assertNotRegex(step.get('run', ''), r'cargo test|test-parts|sccache|CARGO_PROFILE')
                    self.assertLessEqual({'Build release binaries', 'Check that no build folder is in the programs',
                                          'Generate third-party notices',
                                          'Upload rehearsal archives'}, names)
                    self.assertEqual('Verify packaged versions and revisions' in names, leg['platform'] != 'darwin-x64')
                else:
                    # A test leg must never store something under a package's name, and none
                    # of its steps sees a secret.
                    self.assertEqual(names & packaging, set())
                    self.assertNotIn('secrets.', json.dumps(steps))
                    self.assertNotIn('upload-artifact', json.dumps(steps))
                    self.assertLessEqual({'Prepare the test tools', 'Test'}, names)
        checkout = assets['steps'][0]
        self.assertEqual(checkout['with'], {'ref': '${{ needs.prepare.outputs.checked_sha }}',
                                            'persist-credentials': '${{ !matrix.tests }}'})
        self.assertNotIn('rust-cache', text('.github/workflows/release.yml'))
        self.assertNotIn('actions/cache', text('.github/workflows/release.yml'))
        self.assertEqual({leg['os']: (leg['runner'], leg['arm64_host']) for leg in legs if 'tests' in leg}, {
            'linux-arm64': (RELEASE_RUNNERS['linux-arm64'], 'aarch64-unknown-linux-gnu'),
            'windows-arm64': (RELEASE_RUNNERS['windows-arm64'], 'aarch64-pc-windows-msvc')})

    def test_manual_public_release_still_requires_a_tag(self):
        step = self.release_step('Require a tag for a manual release')
        self.assertEqual(step['if'], "github.event_name == 'workflow_dispatch' && !inputs.rehearse && !inputs.rehearse_publish")
        self.assertEqual(step['env']['TAG'], '${{ inputs.tag }}')
        missing = self.run_shell(step['run'], dict(self.env, TAG=''))
        self.assertEqual(missing.returncode, 1, missing.stdout)
        self.assertIn('specify an existing tag', missing.stdout)
        present = self.run_shell(step['run'], dict(self.env, TAG='v1'))
        self.assertEqual(present.returncode, 0, present.stdout)

    def test_release_dev_marker_refuses_public_release_but_warns_in_rehearsal(self):
        (self.root / 'crates').mkdir()
        (self.root / 'docs').mkdir()
        marker = self.root / 'crates' / 'development.rs'
        marker.write_text('// remove before the next public release\n')
        step = self.release_step('Refuse development-only code')
        self.assertNotIn('if', step)
        self.assertEqual(step['env']['REHEARSE'], '${{ inputs.rehearse || inputs.rehearse_publish || false }}')
        live = self.run_shell(step['run'], dict(self.env, REHEARSE='false'), cwd=self.root)
        self.assertEqual(live.returncode, 1, live.stdout)
        self.assertIn('REFUSING:', live.stdout)
        rehearsal = self.run_shell(step['run'], dict(self.env, REHEARSE='true'), cwd=self.root)
        self.assertEqual(rehearsal.returncode, 0, rehearsal.stdout)
        self.assertIn('crates/development.rs:1:', rehearsal.stdout)
        self.assertIn('::warning::', rehearsal.stdout)
        marker.unlink()
        # A published desktop sample keeps its original wording.
        for version in ('v1', 'v2'):
            frozen = self.root / 'crates' / 'tests' / 'vectors' / f'desktop-dev-approval-vectors-{version}'
            frozen.mkdir(parents=True)
            (frozen / 'README.md').write_text('Development only; remove before the next public release.\n')
        clean = self.run_shell(step['run'], dict(self.env, REHEARSE='false'), cwd=self.root)
        self.assertEqual(clean.returncode, 0, clean.stdout)

    def release_verify_env(self, assets):
        return dict(self.env, ASSET_DIR=os.fspath(assets), ASSET_MATRIX=self.release_matrix(),
                    CHECKED_SHA=self.causes_sha)

    def test_release_refuses_a_missing_module_page_before_creating_the_draft(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        labels = [step.get('name') for step in workflow['jobs']['prepare']['steps']]
        label = 'Require the module documentation page'
        self.assertLess(labels.index('Refuse a commit that is not on master'), labels.index(label))
        self.assertLess(labels.index(label), labels.index('Create or update the draft release'))
        step = self.release_step(label)
        result = self.run_shell(step['run'], cwd=self.root)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('REFUSING: docs/module/claustrum.md is missing', result.stdout)

        page = self.root / 'docs/module/claustrum.md'
        page.parent.mkdir(parents=True)
        page.write_text('# Vault documentation\n')
        result = self.run_shell(step['run'], cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_rehearsal_packages_one_module_page_with_a_two_field_sidecar(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        page_job = workflow['jobs']['module_page']
        self.assertEqual(page_job['needs'], 'prepare')
        self.assertNotIn('strategy', page_job)
        self.assertEqual(page_job['if'], 'inputs.rehearse')
        checkout = next(step for step in page_job['steps'] if step.get('uses', '').startswith('actions/checkout@'))
        self.assertEqual(checkout['with']['ref'], '${{ needs.prepare.outputs.checked_sha }}')
        labels = [step.get('name') for step in page_job['steps']]
        self.assertLess(labels.index('Package module page and checksum'), labels.index('Upload rehearsal module page'))

        page = self.root / 'docs/module/claustrum.md'
        page.parent.mkdir(parents=True)
        payload = b'# Vault documentation\n\nRelease-specific content.\n'
        page.write_bytes(payload)
        package = self.release_step('Package module page and checksum')
        result = self.run_shell(package['run'], cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.root / 'module-claustrum.md').read_bytes(), payload)
        digest = hashlib.sha256(payload).hexdigest()
        self.assertEqual((self.root / 'module-claustrum.md.sha256').read_bytes(),
                         f'{digest}  module-claustrum.md\n'.encode())

    def test_rehearsal_packages_causes_from_the_checked_commit_with_a_two_field_sidecar(self):
        sha = commit_causes(self.root)
        (self.root / CAUSES).write_bytes(b'uncommitted working tree edit\n')
        package = self.release_step('Package causes and checksum')
        upload = self.release_step('Upload rehearsal causes')
        self.assertEqual(package['env']['CHECKED_SHA'], '${{ needs.prepare.outputs.checked_sha }}')
        self.assertEqual(upload['with']['name'], 'rehearsal-causes')
        self.assertEqual(upload['with']['path'], 'causes-assets/')
        self.assertEqual(upload['with']['if-no-files-found'], 'error')

        result = self.run_shell(package['run'], dict(self.env, CHECKED_SHA=sha), cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(f'{CAUSES}: OK', result.stdout)
        directory = self.root / 'causes-assets'
        self.assertEqual({path.name for path in directory.iterdir()}, {CAUSES, CAUSES + '.sha256'})
        self.assertEqual((directory / CAUSES).read_bytes(), CAUSES_BYTES)
        digest = hashlib.sha256(CAUSES_BYTES).hexdigest()
        self.assertEqual((directory / (CAUSES + '.sha256')).read_bytes(), f'{digest}  {CAUSES}\n'.encode())

    def test_release_refuses_an_explicit_legacy_replacement_before_redrafting(self):
        legacy_picker = self.root / 'scripts/tested-run.py'
        legacy_picker.parent.mkdir()
        legacy_picker.write_text('print(42)\n')
        git = ['git', '-C', os.fspath(self.root), '-c', 'user.name=Release Test',
               '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false']
        for args in (('init', '-q'), ('add', 'scripts/tested-run.py'), ('commit', '-qm', 'Legacy release'),
                     ('tag', 'v1.2.2')):
            subprocess.run([*git, *args], check=True, capture_output=True)
        legacy = subprocess.check_output([*git, 'rev-parse', 'v1.2.2^{commit}'], text=True).strip()
        current = commit_causes(self.root)
        self.stub_release_gh()

        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        labels = [step.get('name') for step in workflow['jobs']['prepare']['steps']]
        guard = 'Require the checked causes source'
        pick = 'Find the tested run'
        replace = 'Refuse to replace a published release'
        draft = 'Create or update the draft release'
        self.assertLess(labels.index('Refuse a commit that is not on master'), labels.index(guard))
        self.assertLess(labels.index(guard), labels.index(pick))
        self.assertEqual(self.release_step(guard)['env']['CHECKED_SHA'], '${{ steps.checked.outputs.sha }}')
        env = dict(self.env, CHECKED_SHA=legacy, TAG='v1.2.2', REPLACE_PUBLISHED='true', GITHUB_REPOSITORY='scratch/repo',
                   GITHUB_OUTPUT=os.fspath(self.root / 'output'), STUB_IS_DRAFT='false', TITLE='Legacy release',
                   TEXT_FILE=os.fspath(self.root / 'release-text'))
        for label in (name for name in labels if name in (guard, pick, replace, draft)):
            result = self.run_shell(self.release_step(label)['run'], env, cwd=self.root)
            if result.returncode:
                break
        self.assertEqual(label, guard)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f'{CAUSES} is missing from checked commit {legacy}', result.stdout)
        self.assertEqual(self.gh_calls(), [])
        current_result = self.run_shell(self.release_step(guard)['run'], dict(env, CHECKED_SHA=current), cwd=self.root)
        self.assertEqual(current_result.returncode, 0, current_result.stdout)

    def uploaded_release(self):
        self.causes_sha = commit_causes(self.root)
        (self.root / 'scripts').mkdir()
        shutil.copyfile(ROOT / 'scripts/tested-run.py', self.root / 'scripts/tested-run.py')
        assets = self.root / 'uploaded'
        assets.mkdir()
        names = [f'{binary}-{platform}.zip' for platform in RELEASE_RUNNERS for binary in ('ck-auth', 'ck-claustrum')]
        for name in [*names, 'module-claustrum.md', CAUSES]:
            payload = CAUSES_BYTES if name == CAUSES else (name + ' uploaded bytes').encode()
            (assets / name).write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            (assets / (name + '.sha256')).write_text(f'{digest}  {name}\n')
        (assets / 'release-manifest.json').write_text(json.dumps(release_manifest_body()))
        self.executable('gh', '''case "$*" in
          *"--json body"*) exit 98;;
          *"release download"*)
            shift 3
            destination=.; patterns=()
            while [ "$#" -gt 0 ]; do
              case "$1" in
                --dir) destination="$2"; shift 2;;
                --pattern|-p) patterns+=("$2"); shift 2;;
                --repo) shift 2;;
                *) exit 99;;
              esac
            done
            mkdir -p "$destination"
            for pattern in "${patterns[@]}"; do
              cp "$HOME/uploaded/"$pattern "$destination/"
            done;;
          *"release edit"*) printf '%s\n' "$@" > "$HOME/publish-edit-args";;
          *) exit 99;;
        esac''')
        return assets

    def test_release_asset_gate_checks_downloaded_zip_bytes_against_sidecars(self):
        assets = self.uploaded_release()
        step = self.release_step('Verify uploaded asset names and checksums')
        env = self.release_verify_env(assets)
        for archive in sorted(assets.glob('*.zip')):
            with self.subTest(archive=archive.name):
                original = archive.read_bytes()
                archive.write_bytes(original + b'changed after packaging')
                result = self.run_shell(step['run'], env, cwd=self.root)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f'{archive.name}: FAILED', result.stdout)
                archive.write_bytes(original)
        result = self.run_shell(step['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_release_asset_gate_checks_downloaded_module_page_against_its_sidecar(self):
        assets = self.uploaded_release()
        step = self.release_step('Verify uploaded asset names and checksums')
        env = self.release_verify_env(assets)
        result = self.run_shell(step['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('module-claustrum.md: OK', result.stdout)

        (assets / 'module-claustrum.md').write_bytes(b'changed after packaging')
        result = self.run_shell(step['run'], env, cwd=self.root)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('module-claustrum.md: FAILED', result.stdout)

    def test_release_asset_gate_rejects_a_sidecar_for_a_different_zip(self):
        assets = self.uploaded_release()
        sidecar = 'ck-auth-linux-arm64.zip.sha256'
        step = self.release_step('Verify uploaded asset names and checksums')
        env = self.release_verify_env(assets)
        path = assets / sidecar
        path.write_bytes(path.read_bytes().replace(b'  ', b' *', 1).replace(b'\n', b'\r\n'))
        valid = self.run_shell(step['run'], env, cwd=self.root)
        self.assertEqual(valid.returncode, 0, valid.stdout)
        path.write_bytes((assets / 'ck-auth-linux-x64.zip.sha256').read_bytes())
        result = self.run_shell(step['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f'{sidecar} must describe ck-auth-linux-arm64.zip', result.stdout)

    def test_release_asset_gate_rejects_a_wrong_core_floor(self):
        assets = self.uploaded_release()
        step = self.release_step('Verify uploaded asset names and checksums')
        env = self.release_verify_env(assets)
        for body in ('', '{"requires_core":"0.0.0"}'):
            with self.subTest(body=body):
                (assets / 'release-manifest.json').write_text(body)
                result = self.run_shell(step['run'], env, cwd=self.root)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('release-manifest.json does not match the minimum core version', result.stdout)

    def test_release_asset_gate_rejects_a_missing_or_wrong_store_declaration(self):
        assets = self.uploaded_release()
        step = self.release_step('Verify uploaded asset names and checksums')
        env = self.release_verify_env(assets)
        core = workspace_core_version()
        for stores in (None, {}, {'store.db': workspace_store_format() - 1}, {'other.db': workspace_store_format()}):
            with self.subTest(stores=stores):
                body = {'requires_core': core} if stores is None else {'requires_core': core, 'stores': stores}
                (assets / 'release-manifest.json').write_text(json.dumps(body))
                result = self.run_shell(step['run'], env, cwd=self.root)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('release-manifest.json does not declare store.db at format', result.stdout)

    def test_release_asset_revision_refuses_a_different_checked_commit(self):
        built_sha = 'a' * 40
        self.executable('git', f'[[ "$*" == "rev-parse HEAD" ]] || exit 1; echo {built_sha}')
        step = self.release_step('Resolve the built revision')
        output = self.root / 'output'
        for checked_sha in (built_sha, 'b' * 40, ''):
            with self.subTest(checked_sha=checked_sha):
                output.write_text('')
                env = dict(self.env, CHECKED_SHA=checked_sha, GITHUB_OUTPUT=os.fspath(output))
                result = self.run_shell(step['run'], env, cwd=self.root)
                if checked_sha == built_sha:
                    self.assertEqual(result.returncode, 0, result.stdout)
                    self.assertEqual(output.read_text(), f'sha={built_sha}\n')
                else:
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn('REFUSING:', result.stdout)
                    self.assertEqual(output.read_text(), '')

    def test_release_smoke_checks_the_packaged_version_and_revision_without_a_tag(self):
        step = self.release_step('Verify packaged versions and revisions')
        self.assertEqual(step['env']['CRATE_VERSION'], '${{ needs.prepare.outputs.version }}')
        self.assertEqual(step['env']['BUILT_REV'], '${{ steps.rev.outputs.sha }}')
        library = self.root / 'scripts/lib'
        library.mkdir(parents=True)
        shutil.copyfile(ROOT / 'scripts/lib/ckdev-binary.sh', library / 'ckdev-binary.sh')
        shutil.copyfile(ROOT / 'scripts/verify-packaged-programs.sh', library.parent / 'verify-packaged-programs.sh')
        dist = self.root / 'dist'
        dist.mkdir()
        (dist / 'artifact.zip').touch()
        self.executable('unzip', 'cp -p "$HOME/bin/ck-auth" "$HOME/bin/ck-claustrum" .')
        for binary in ('ck-auth', 'ck-claustrum'):
            self.executable(binary, f'''case "$*" in
  --version) printf '%s %s (%s)\\n' '{binary}' "$STUB_VERSION" "$STUB_REV" ;;
  --causes) if [ "$STUB_BAD_CAUSES" = '{binary}' ]; then
              printf '%s' "$(< "$HOME/printed-causes")"
            else
              cat "$HOME/printed-causes"
            fi ;;
  *) exit 99 ;;
esac''')
        sha = commit_causes(self.root)
        (self.root / CAUSES).write_bytes(b'working tree changes must not affect packaged probes\n')
        (self.root / 'printed-causes').write_bytes(CAUSES_BYTES)
        env = dict(self.env, RUNNER_OS='Linux', CRATE_VERSION='1.2.3', BUILT_REV=sha)
        for version, revision, bad_causes, refusal in (
                ('1.2.3', sha, '', None),
                ('1.2.30', sha, '', 'does not report crate version'),
                ('1.2.3', 'b' * 40, '', 'reports a revision that is not the checked-out source'),
                *(('1.2.3', sha, binary, f'{binary} --causes does not emit the committed {CAUSES} bytes')
                  for binary in ('ck-auth', 'ck-claustrum'))):
            with self.subTest(version=version, revision=revision, bad_causes=bad_causes):
                result = self.run_shell(step['run'], dict(env, STUB_VERSION=version, STUB_REV=revision,
                                                         STUB_BAD_CAUSES=bad_causes), cwd=self.root)
                if refusal is None:
                    self.assertEqual(result.returncode, 0, result.stdout)
                    self.assertIn('ck-auth ->', result.stdout)
                    self.assertIn('ck-claustrum ->', result.stdout)
                else:
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn(refusal, result.stdout)

    def release_step(self, label, path='.github/workflows/release.yml'):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / path))
        for job in workflow['jobs'].values():
            for step in job.get('steps', []):
                if step.get('name') == label:
                    # Preserve Python heredoc indentation; the workflow summary parser
                    # flattens block scalars and is not an execution-source parser.
                    lines = text(path).splitlines()
                    index = lines.index('      - name: ' + label)
                    while lines[index] != '        run: |':
                        if lines[index].startswith('        run: '):
                            step['run'] = lines[index][len('        run: '):] + '\n'
                            return step
                        index += 1
                    index += 1
                    body = []
                    while index < len(lines) and (lines[index].startswith('          ') or not lines[index]):
                        body.append(lines[index][10:])
                        index += 1
                    step['run'] = '\n'.join(body) + '\n'
                    return step
        self.fail('missing release step: ' + label)

    def stub_release_gh(self):
        """Log each gh call's argv as JSON and stub `gh release view` state checks."""
        self.executable('gh', r'''
python3 -c 'import json, sys; f = open(sys.argv[1], "a", encoding="utf-8"); f.write(json.dumps(sys.argv[2:]) + "\n"); f.close()' "$HOME/gh-calls.jsonl" "$@"
if [ "$1" = release ] && [ "$2" = view ]; then
  for arg in "$@"; do
    if [ "$arg" = "--json" ]; then
      printf '%s\n' "${STUB_IS_DRAFT:-true}"
      exit 0
    fi
  done
  [ "${STUB_RELEASE_EXISTS:-1}" = "1" ]
  exit $?
fi
exit 0
''')

    def gh_calls(self):
        log = self.root / 'gh-calls.jsonl'
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def test_published_release_requires_explicit_replacement(self):
        self.stub_release_gh()
        text_file = self.root / 'text.md'
        text_file.write_bytes(b'Published body from release-text\n')
        step = self.release_step('Refuse to replace a published release')
        labels = [step.get('name') for step in module('lib/workflow-gates').parse_workflow(
            os.fspath(ROOT / '.github/workflows/release.yml'))['jobs']['prepare']['steps']]
        self.assertLess(labels.index(step['name']), labels.index('Create or update the draft release'))
        env = dict(self.env, TAG='v0.6.0', GITHUB_REPOSITORY='scratch/repo',
                   REPLACE_PUBLISHED='false', TITLE='Credential Vault (Claustrum) 0.6.0',
                   TEXT_FILE=os.fspath(text_file), STUB_RELEASE_EXISTS='1', STUB_IS_DRAFT='false')
        result = self.run_shell(step['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('is published', result.stdout)
        self.assertEqual([call[:2] for call in self.gh_calls()],
                         [['release', 'view'], ['release', 'view']])

        for allowed in ({'REPLACE_PUBLISHED': 'true'}, {'STUB_IS_DRAFT': 'true'}, {'STUB_RELEASE_EXISTS': '0'}):
            result = self.run_shell(step['run'], dict(env, **allowed), cwd=self.root)
            self.assertEqual(result.returncode, 0, result.stdout)
        create = self.release_step('Create or update the draft release')
        result = self.run_shell(create['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        edit_calls = [call for call in self.gh_calls() if call[:2] == ['release', 'edit']]
        self.assertEqual(len(edit_calls), 1)
        self.assertEqual(edit_calls[0][edit_calls[0].index('--title') + 1], 'Credential Vault (Claustrum) 0.6.0')

    def test_release_draft_create_and_edit_pass_step_title_and_text_unchanged(self):
        self.stub_release_gh()
        text_dir = self.root / 'release text'
        text_dir.mkdir()
        text_file = text_dir / 'text.md'
        text_bytes = (
            b"The vault keeps secrets.\n\nCortexKit 0.25.12 or newer.\n\n"
            b"## What's new\n\n- `tick` and $(touch pwned) and 'single' \"double\"\n"
        )
        text_file.write_bytes(text_bytes)
        title = 'Credential Vault (Claustrum) 0.6.0 "rc" $(touch pwned)'
        step = self.release_step('Create or update the draft release')
        self.assertNotIn('${{', step['run'])
        self.assertEqual(step['env']['TITLE'], '${{ steps.release-text.outputs.title }}')
        self.assertEqual(step['env']['TEXT_FILE'], '${{ steps.release-text.outputs.text-file }}')

        cases = (
            ('create', {'STUB_RELEASE_EXISTS': '0'}, 'create', {'--draft', '--verify-tag'}),
            ('edit', {'STUB_RELEASE_EXISTS': '1'}, 'edit', {'--draft=true'}),
        )
        for label, extra, verb, flags in cases:
            with self.subTest(case=label):
                (self.root / 'gh-calls.jsonl').unlink(missing_ok=True)
                env = {**self.env, 'TAG': 'v0.6.0', 'GITHUB_REPOSITORY': 'scratch/repo',
                       'TITLE': title,
                       'TEXT_FILE': os.fspath(text_file), **extra}
                result = self.run_shell(step['run'], env, cwd=self.root)
                self.assertEqual(result.returncode, 0, result.stdout)
                calls = [call for call in self.gh_calls() if call[:2] != ['release', 'view']]
                self.assertEqual([call[:2] for call in calls], [['release', verb]])
                args = calls[0]
                self.assertNotIn('--notes', args)
                self.assertEqual(args[args.index('--title') + 1], title)
                notes_arg = args[args.index('--notes-file') + 1]
                self.assertEqual(notes_arg, os.fspath(text_file))
                self.assertEqual(Path(notes_arg).read_bytes(), text_bytes)
                for flag in flags:
                    self.assertIn(flag, args)
                self.assertFalse((self.root / 'pwned').exists(), title + ' must not be evaluated as shell')

    def test_release_publishes_exact_step_text_without_rewriting_body(self):
        # A small stateful gh stand-in: release view returns body with CRLF line
        # endings as GitHub's API does, so re-reading and re-uploading the body in
        # publish would change its bytes and fail the comparison below.
        gh = self.bin / 'gh'
        gh.write_text(r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

state_path = Path(os.environ["GH_STATE"])
args = sys.argv[1:]

def option(name):
    return args[args.index(name) + 1] if name in args else None

if args[:2] == ["release", "view"]:
    if not state_path.exists():
        sys.exit(1)
    state = json.loads(state_path.read_text())
    if "--json" in args:
        field = args[args.index("--json") + 1]
        if field == "isDraft":
            print("true" if state["isDraft"] else "false")
        elif field == "body":
            body = bytes.fromhex(state["body"]).decode().replace("\n", "\r\n").rstrip("\r\n")
            print(body)
        else:
            sys.exit(99)
    sys.exit(0)

if args[:2] == ["release", "create"]:
    state = {"isDraft": "--draft" in args, "title": option("--title"),
             "body": Path(option("--notes-file")).read_bytes().hex()}
    state_path.write_text(json.dumps(state))
    sys.exit(0)

if args[:2] == ["release", "edit"]:
    state = json.loads(state_path.read_text())
    if option("--title") is not None:
        state["title"] = option("--title")
    if option("--notes-file") is not None:
        state["body"] = Path(option("--notes-file")).read_bytes().hex()
    if "--draft=true" in args or "--draft" in args:
        state["isDraft"] = True
    if "--draft=false" in args:
        state["isDraft"] = False
    state_path.write_text(json.dumps(state))
    sys.exit(0)

sys.exit(99)
''')
        gh.chmod(0o700)
        text_file = self.root / 'text.md'
        text_bytes = b'First paragraph.\n\n- item one\n- item two\n'
        text_file.write_bytes(text_bytes)
        state_path = self.root / 'release-state.json'
        env = dict(self.env, GH_STATE=os.fspath(state_path), TAG='v0.6.0',
                   GITHUB_REPOSITORY='scratch/repo',
                   TITLE='Credential Vault (Claustrum) 0.6.0', TEXT_FILE=os.fspath(text_file))
        create = self.release_step('Create or update the draft release')
        result = self.run_shell(create['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        state = json.loads(state_path.read_text())
        self.assertTrue(state['isDraft'])
        self.assertEqual(bytes.fromhex(state['body']), text_bytes)

        publish = self.release_step('Undraft the release')
        result = self.run_shell(publish['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        state = json.loads(state_path.read_text())
        self.assertFalse(state['isDraft'])
        self.assertEqual(bytes.fromhex(state['body']), text_bytes)
        self.assertEqual(state['title'], 'Credential Vault (Claustrum) 0.6.0')

    def test_release_version_is_resolved_once_and_checked_before_the_draft(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        jobs = workflow['jobs']
        version_steps = [(name, step) for name, job in jobs.items()
                         for step in job['steps'] if step.get('name') == 'Resolve the crate version']
        self.assertEqual(len(version_steps), 1)
        job_name, version_step = version_steps[0]
        self.assertEqual(job_name, 'prepare')
        self.assertEqual(version_step['id'], 'version')
        self.assertNotIn('if', version_step)
        self.assertEqual(jobs['prepare']['outputs']['version'], '${{ steps.version.outputs.version }}')

        self.executable('cargo', r'''printf '%s\n' "$@" > "$HOME/cargo-args"
printf '{"packages":[{"name":"other","version":"9.9.9"},{"name":"credentials-module","version":"0.6.0"}]}\n'
''')
        output = self.root / 'version-output'
        output.write_text('')
        result = self.run_shell(version_step['run'], dict(self.env, GITHUB_OUTPUT=os.fspath(output)))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(output.read_text(), 'version=0.6.0\n')
        cargo_args = (self.root / 'cargo-args').read_text().splitlines()
        self.assertIn('metadata', cargo_args)
        self.assertIn('--no-deps', cargo_args)

        names = [step.get('name') for step in jobs['prepare']['steps']]
        draft_at = names.index('Create or update the draft release')
        for earlier in ('Refuse a commit that is not on master', 'Resolve the crate version',
                        'Refuse a tag that disagrees with the crate version'):
            self.assertLess(names.index(earlier), draft_at, earlier)
        self.assertLess(names.index('Resolve the crate version'),
                        names.index('Refuse a tag that disagrees with the crate version'))
        check = self.release_step('Refuse a tag that disagrees with the crate version')
        for tag, expected in (('v0.6.0', 0), ('v0.5.0', 1)):
            result = self.run_shell(check['run'], dict(self.env, TAG=tag, CRATE_VERSION='0.6.0'), cwd=self.root)
            self.assertEqual(result.returncode, expected, result.stdout)
            if expected:
                self.assertIn('REFUSING:', result.stdout)

    def test_release_text_action_is_pinned_and_checks_docs_except_in_rehearsal(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        steps = {step.get('name'): step for step in workflow['jobs']['prepare']['steps']}
        step = steps["Write the release's title and text"]
        self.assertEqual(step['id'], 'release-text')
        self.assertNotIn('if', step)
        self.assertRegex(step['uses'], r'^cortexkit/commons/\.github/actions/release-text@[0-9a-f]{40}$')
        self.assertEqual(
            step['uses'],
            'cortexkit/commons/.github/actions/release-text@fb38d47a94ec9b57926f247efc2aab981f929244')
        self.assertEqual(step['with'], {
            'module-id': 'claustrum',
            'version': '${{ steps.version.outputs.version }}',
            'page': 'docs/module/claustrum.md',
            'manifest': 'release-manifest.json',
            'first-version': '0.1.0',
            'changes': '.cortexkit/release-notes/v${{ steps.version.outputs.version }}.md',
            'check-docs': '${{ !inputs.rehearse && !inputs.rehearse_publish }}',
        })
        # A manual dispatch for an existing tag runs on a branch github.ref, where
        # the action's github.ref_type default would skip checking the docs address.
        # Both inputs are unset for that dispatch.
        self.assertNotIn('github.ref', step['with']['check-docs'])

        # GitHub ended a trial although this step had `continue-on-error`.
        self.assertNotIn('continue-on-error', step)

        # A trial only warns about the address, whatever it answers.
        warning = steps['Warn about the docs address']
        self.assertEqual(warning['if'], 'inputs.rehearse_publish')
        self.assertIn('--location', warning['run'])
        for curl, warns in (('echo -n 200', False), ('echo -n 404', True), ('echo -n 000; exit 7', True)):
            self.executable('curl', curl)
            result = self.run_shell(warning['run'], self.env)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual('::warning::' in result.stdout, warns, result.stdout)

    def test_current_version_has_release_notes_without_wrapped_paragraphs(self):
        # Self-check the scanner: consecutive list items are separate blocks, while
        # a sentence broken across two source lines is flagged.
        sample = '# Title\n\nOne line paragraph.\n\n- item one\n- item two\n\nWraps here\nand here.\n'
        self.assertEqual(wrapped_note_lines(sample), [9])

        manifest = text('crates/credentials-module/Cargo.toml')
        package = manifest.split('[package]', 1)[1].split('\n[', 1)[0]
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', package)
        self.assertIsNotNone(match, 'credentials-module package version not found')
        version = match.group(1)

        relative = f'.cortexkit/release-notes/v{version}.md'
        notes = ROOT / relative
        self.assertTrue(notes.is_file(), f'{relative} is missing; write release notes before tagging v{version}')
        body = notes.read_text(encoding='utf-8')
        self.assertTrue(body.strip(), f'{relative} is empty')
        # The shared release-text step drops a leading H1 heading and refuses when
        # nothing remains beneath it.
        stripped = body.lstrip()
        body_without_heading = stripped.partition('\n')[2].strip() if stripped.startswith('# ') else body.strip()
        self.assertTrue(body_without_heading, f'{relative} has only a heading, no release text')
        wrapped = wrapped_note_lines(body)
        self.assertEqual(wrapped, [], f'{relative} has lines wrapped mid-paragraph at lines {wrapped}')

    def test_release_asset_gate_requires_expected_names(self):
        assets = self.uploaded_release()
        step = self.release_step('Verify uploaded asset names and checksums')
        env = self.release_verify_env(assets)
        for asset in sorted(assets.iterdir()):
            with self.subTest(asset=asset.name):
                hold = self.root / 'held-asset'
                asset.rename(hold)
                result = self.run_shell(step['run'], env, cwd=self.root)
                hold.rename(asset)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f'missing {asset.name}', result.stdout)

    def test_release_manifest_is_generated_from_workspace_core_floor(self):
        version = workspace_core_version()
        resolve = self.release_step('Resolve minimum core version')
        output = self.root / 'core-output'
        result = self.run_shell(resolve['run'], dict(self.env, GITHUB_OUTPUT=os.fspath(output)), cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(output.read_text(), f'requires_core={version}\nstore_format={workspace_store_format()}\n')
        self.assertIn('python3 scripts/release-manifest.py', resolve['run'])

        generate = self.release_step('Generate release manifest')
        self.assertEqual(generate['env']['REQUIRES_CORE'], '${{ steps.core.outputs.requires_core }}')
        self.assertEqual(generate['env']['STORE_FORMAT'], '${{ steps.core.outputs.store_format }}')
        env = dict(self.env, REQUIRES_CORE=version, STORE_FORMAT=str(workspace_store_format()))
        result = self.run_shell(generate['run'], env, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(json.loads((self.root / 'release-manifest.json').read_text()),
                         release_manifest_body())

        # release-manifest.json feeds the shared text step, and a release compares the
        # tested run's manifest with it, so it must exist before both.
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        labels = [step.get('name') for step in workflow['jobs']['prepare']['steps']]
        self.assertLess(labels.index('Resolve minimum core version'), labels.index('Generate release manifest'))
        self.assertLess(labels.index('Generate release manifest'), labels.index("Write the release's title and text"))
        self.assertLess(labels.index('Generate release manifest'), labels.index('Find the tested run'))

    def test_acceptance_docs_describe_staged_identity_not_old_build_comparison(self):
        accept = text('docs/operator-runbook.md').split('### Accept\n', 1)[1]
        digest = next(line for line in accept.splitlines() if line.startswith('| ') and 'hash' in line)
        self.assertIn('staged artifact', digest)
        self.assertIn('installed', digest)
        self.assertNotIn('differs from the **old**', digest)
        self.assertIn('no-op deployment', accept)
        self.assertIn('optional staged directory', accept)

    def test_acceptance_docs_describe_healthy_retired_credentials(self):
        accept = text('docs/operator-runbook.md').split('### Accept\n', 1)[1]
        status = next(line for line in accept.splitlines() if line.startswith('| `ck auth status`'))
        self.assertIn('vault: ok', status)
        self.assertIn('retired', status)
        self.assertNotIn('N/N serving', text('scripts/accept-deploy.sh'))

    def test_post_deploy_train_command_supplies_required_name(self):
        post = text('docs/operator-runbook.md').split('After `accept-deploy.sh` and the live probe pass', 1)[1]
        post = post.split('`scripts/gate.sh` is post-deploy', 1)[0]
        self.assertIn('./scripts/train-push.sh <train-name>', post)
        self.assertIn('reuse', post)

    def test_contributor_docs_require_windows_offline_bun_cache(self):
        document = ' '.join(text('CONTRIBUTING.md').split())
        self.assertIn('Windows Bun install/build/typecheck and package tests run in both GitHub CI and the full gate', document)
        self.assertIn('--frozen-lockfile --offline', document)
        self.assertIn('Missing required tools or cache entries fail the offline job rather than fetching.', document)

    def test_operator_docs_require_workspace_core_floor(self):
        version = workspace_core_version()
        for path in ('README.md', 'docs/operator-runbook.md'):
            document = ' '.join(text(path).split())
            match = re.search(r'subc-core(?: \(the supervisor core\), version)? ([0-9]+\.[0-9]+\.[0-9]+)', document)
            if match is None:
                raise AssertionError(f'{path} does not name a numeric subc-core floor')
            self.assertEqual(match.group(1), version, path)

    def test_handwritten_release_notes_are_gone_and_runbook_keeps_manual_hints(self):
        source = text('.github/workflows/release.yml')
        for removed in ('inputs.notes', 'RELEASE_NOTES', '__REQUIRES_CORE__', 'release-notes.txt'):
            self.assertNotIn(removed, source)
        # Linux and Windows gained native master-key stores; the notes must not tell
        # users those platforms have none.
        self.assertNotIn('there is no keychain', source)
        # Facts that used to live only in the release page's hand-written footer now
        # have one home in the operator runbook's manual-install section.
        runbook = ' '.join(text('docs/operator-runbook.md').split())
        for phrase in ('Intel macOS assets are cross-compiled on Apple Silicon',
                       'other assets build on their target architecture', '.zip.sha256',
                       'Developer ID signed', 'Gatekeeper', 'quarantine attribute',
                       'ck auth bootstrap', 'no master key has been provisioned',
                       'Keychain', 'Credential Manager', 'Secret Service',
                       '--key-path <file>', 'CK_MASTER_KEY_PATH=<file>',
                       'no automatic fallback', 'key-source', 'subc-core'):
            self.assertIn(phrase, runbook)

    def test_workflow_inputs_are_data_not_shell_source(self):
        gates = module('lib/workflow-gates')
        for path in ('.github/workflows/release.yml', '.github/workflows/publish-client.yml'):
            workflow = gates.parse_workflow(os.fspath(ROOT / path))
            for job in workflow['jobs'].values():
                for step in job.get('steps', []):
                    self.assertNotRegex(step.get('run', ''), r'\$\{\{\s*(?:inputs\.|github\.ref_name)')

    def test_npm_publish_is_master_only_and_bun_matches_ci(self):
        # A failing step, not a job `if`: a skipped job reads as green.
        step = self.release_step('Refuse to publish from anything but master', '.github/workflows/publish-client.yml')
        refused = self.run_shell(step['run'], dict(self.env, REF='refs/heads/feature'))
        self.assertEqual(refused.returncode, 1, refused.stdout)
        self.assertIn('REFUSING', refused.stdout)
        self.assertEqual(self.run_shell(step['run'], dict(self.env, REF='refs/heads/master')).returncode, 0)
        self.assertIn('bun-version: 1.3.14', text('.github/workflows/publish-client.yml'))

    def test_ci_clippy_covers_every_gate_seam(self):
        gate = text('scripts/gate.sh')
        ci = text('.github/workflows/ci.yml')
        gate_flags = re.search(r'--features (credentials-core/test-support,kill9[^\s]+)', gate).group(1).split(',')[1:]
        ci_flags = re.search(r'cargo clippy.*--features ([^\s]+)', ci).group(1).split(',')
        self.assertEqual(set(gate_flags), set(ci_flags))

    def test_landing_ci_matrix_and_required_macos_keychain_test(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/ci.yml'))
        job = workflow['jobs']['test']
        self.assertEqual(job['name'], 'Test (${{ matrix.label || matrix.os }})')
        self.assertEqual(job['runs-on'], '${{ matrix.runner }}')
        matrix = job['strategy']['matrix']
        self.assertEqual(set(matrix), {'include'})
        self.assertCountEqual(matrix['include'], [
            {'os': 'ubuntu', 'runner': 'ubuntu-latest', 'tests': 'all', 'minutes': '30'},
            {'os': 'ubuntu', 'label': 'ubuntu-checks', 'runner': 'ubuntu-latest', 'checks': 'true'},
            {'os': 'windows', 'runner': 'windows-latest', 'tests': 'rest', 'minutes': '20'},
            {'os': 'windows', 'label': 'windows-checks', 'runner': 'windows-latest', 'checks': 'true', 'minutes': '25'},
            {'os': 'windows', 'label': 'windows-module', 'runner': 'windows-latest', 'tests': 'module-unit', 'minutes': '15'},
            {'os': 'windows', 'label': 'windows-module-cli', 'cache': 'windows-module', 'runner': 'windows-latest', 'tests': 'module-integration', 'minutes': '20'},
            {'os': 'macos', 'runner': 'macos-15', 'tests': 'rest', 'checks': 'true', 'minutes': '10'},
            {'os': 'macos', 'label': 'macos-module', 'runner': 'macos-latest', 'tests': 'module', 'minutes': '25'},
        ])
        steps = {step.get('name'): step for step in job['steps']}
        native = steps['macOS Keychain round trips']
        self.assertEqual(native['if'], "matrix.checks && runner.os == 'macOS'")
        self.assertEqual(native['env']['CK_NATIVE_STORE_TESTS'], '1')
        self.assertEqual(native['timeout-minutes'], '8')
        self.assertIn("perl -e 'alarm 60; exec @ARGV' /usr/bin/security", native['run'])
        self.assertLess(native['run'].index("probe_delete 'delete Current'"),
                        native['run'].index('cargo test'))
        self.assertNotIn(' lock-keychain', native['run'])
        self.assertIn('--test native_store -- --ignored', native['run'])
        self.assertNotIn('continue-on-error', native)
        cleanup = steps['Restore macOS Keychain settings']
        self.assertEqual(cleanup['if'], "always() && runner.os == 'macOS'")

    def test_rust_caches_are_kept_per_job_and_written_by_master_alone(self):
        job = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/ci.yml'))['jobs']['test']
        caches = [step for step in job['steps'] if 'rust-cache' in step.get('uses', '')]
        self.assertEqual(len(caches), 1)
        # Older versions delete most crates before saving: see the comment in ci.yml.
        self.assertIn('rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3', text('.github/workflows/ci.yml'))
        self.assertEqual(caches[0]['with']['save-if'], "${{ github.ref == 'refs/heads/master' && !matrix.cache }}")
        self.assertEqual(caches[0]['with']['key'], '${{ matrix.cache || matrix.label || matrix.os }}')
        # Only the settings count, not the comments around them.
        profiles, inside = [], False
        for line in text('Cargo.toml').splitlines():
            line = line.split('#')[0].strip()
            if line.startswith('['):
                inside = line.startswith('[profile')
            if inside and line:
                profiles.append(line)
        digest = hashlib.sha256('\n'.join(profiles).encode()).hexdigest()[:8]
        self.assertEqual(caches[0]['with']['prefix-key'], f'v0-rust-{digest}',
                         'the build profiles changed: write this prefix-key into ci.yml')
        entries = job['strategy']['matrix']['include']
        labels = [entry.get('label', entry['os']) for entry in entries]
        self.assertEqual(len(labels), len(set(labels)))
        for entry in entries:
            if 'cache' in entry:
                writer = entries[labels.index(entry['cache'])]
                self.assertNotIn('cache', writer)
                self.assertEqual((writer['os'], writer['runner']), (entry['os'], entry['runner']))

    def test_test_builds_carry_line_tables_and_release_builds_are_untouched(self):
        parse = module('lib/workflow-gates').parse_workflow
        ci = parse(os.fspath(ROOT / '.github/workflows/ci.yml'))
        release = parse(os.fspath(ROOT / '.github/workflows/release.yml'))
        self.assertEqual(ci['jobs']['test']['env']['CARGO_PROFILE_DEV_DEBUG'],
                         "${{ matrix.os == 'macos' && '0' || 'line-tables-only' }}")
        tools = self.release_step('Prepare the test tools')
        self.assertEqual(tools['if'], 'matrix.tests')
        self.assertIn("echo 'CARGO_PROFILE_DEV_DEBUG=line-tables-only' >> \"$GITHUB_ENV\"", tools['run'])
        # No profile setting reaches the job that builds what people install.
        for env in (release['env'], release['jobs']['assets']['env']):
            self.assertFalse([name for name in env if name.startswith('CARGO_PROFILE')])
        self.assertNotIn('CARGO_PROFILE_RELEASE', text('.github/workflows/ci.yml'))

    def test_only_the_windows_tests_build_an_sqlite_that_never_waits_for_the_disk(self):
        parse = module('lib/workflow-gates').parse_workflow
        job = parse(os.fspath(ROOT / '.github/workflows/ci.yml'))['jobs']['test']
        self.assertEqual(job['env']['LIBSQLITE3_FLAGS'], "${{ matrix.os == 'windows' && '-DSQLITE_NO_SYNC' || '' }}")
        cache = next(step for step in job['steps'] if 'rust-cache' in step.get('uses', ''))
        self.assertEqual(cache['with']['env-vars'], 'LIBSQLITE3_FLAGS')
        # The programs that ci.yml builds like released ones come from Linux.
        for step in job['steps']:
            if '--release' in step.get('run', '') or 'test_escape_hatches' in step.get('run', ''):
                self.assertIn("runner.os == 'Linux'", step['if'])
        # A vault that people install must have its data on the disk before it answers.
        for path in ('.github/workflows/release.yml', 'scripts/release-build.sh', 'scripts/macos-sign-notarize.sh'):
            for word in ('LIBSQLITE3', 'NO_SYNC'):
                self.assertNotIn(word, text(path), path)
        for config in ('.cargo/config.toml', '.cargo/config'):
            self.assertFalse((ROOT / config).exists(), 'repeat or refuse its LIBSQLITE3_FLAGS here')

    def test_ci_refuses_cheaply_before_it_builds(self):
        steps = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/ci.yml'))['jobs']['test']['steps']
        labels = [step.get('name') or step['uses'].split('@')[0] for step in steps]
        order = ['Endpoint hosts', 'dtolnay/rust-toolchain', 'Format check', 'Bun test packages', 'Script contracts',
                 'Swatinem/rust-cache', 'Clippy', 'Linux Secret Service round trips and locked refusal', 'Test',
                 'Build subc binaries (real-daemon e2e)']
        self.assertEqual(sorted(order, key=labels.index), order)
        scans = [step['name'] for step in steps if step.get('run', '').startswith(('python3 scripts/check-', 'bash scripts/check-'))]
        for name in scans:
            # This one resolves every dependency, so it comes after the cache that holds them.
            if name != 'Outside path deps':
                self.assertLess(labels.index(name), labels.index('dtolnay/rust-toolchain'), name)

    def test_windows_runtime_workflows_are_a_required_ci_and_gate_arm(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/ci.yml'))
        steps = workflow['jobs']['test']['steps']
        step = next(step for step in steps if step.get('name') == 'Windows CI checks')
        self.assertEqual(step.get('if'), "runner.os == 'Windows'")
        self.assertNotIn('continue-on-error', step)
        self.assertEqual(step['shell'], 'bash')
        self.assertTrue(step['run'].endswith(' bash scripts/gate.sh --lane windows-ci'))
        self.assertIn('windows-ci) windows_ci ;;', text('scripts/gate.sh'))
        self.assertIn('source scripts/windows-ci.sh', text('scripts/gate.sh'))
        gate = text('scripts/windows-ci.sh').replace('\\\n', '').splitlines()
        arm = next(line for line in gate if 'run_expect 4 "Windows operator filesystem workflows"' in line)
        self.assertIn('--features credentials-module/windows-runtime-test-seam', arm)
        self.assertIn('--test windows_runtime -- --nocapture --test-threads=1', arm)

    def test_release_tokens_are_scoped_and_build_is_registry_only(self):
        workflow = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/release.yml'))
        self.assertEqual(workflow['permissions'], {'contents': 'read'})
        ci = module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / '.github/workflows/ci.yml'))
        self.assertEqual(ci['permissions'], {'contents': 'read'})
        steps = [step for name, job in workflow['jobs'].items() if name != 'intel_proof' for step in job['steps']]
        repositories = [step.get('with', {}).get('repository') for step in steps]
        self.assertNotIn('cortexkit/subconscious', repositories)
        self.assertNotIn('cortexkit/commons', repositories)
        self.assertFalse(any('sibling' in step.get('name', '').lower() for step in steps))
        self.uploaded_release()
        destination = self.root / workflow['jobs']['verify']['env']['ASSET_DIR']
        env = dict(self.release_verify_env(destination), TAG='v1', GITHUB_REPOSITORY='scratch/repo')
        download = self.release_step('Download draft release assets')
        verify = self.release_step('Verify uploaded asset names and checksums')
        publish = self.release_step('Undraft the release')
        for step in (download, verify, publish):
            result = self.run_shell(step['run'], env, cwd=self.root)
            self.assertEqual(result.returncode, 0, result.stdout)
        edit_args = (self.root / 'publish-edit-args').read_text().splitlines()
        self.assertIn('--draft=false', edit_args)
        for rewriting_flag in ('--notes', '--notes-file', '--title'):
            self.assertNotIn(rewriting_flag, edit_args)

    def test_fixture_prefix_needs_path_boundary(self):
        fixtures = module('check-fixture-line-endings')
        self.assertFalse(fixtures.is_covered('a/fixtures_v2', ['a/fixtures/**']))
        for path, patterns, wanted in fixtures.MATCHER_CONTROL:
            self.assertEqual(fixtures.is_covered(path, list(patterns)), wanted)

    def test_typescript_exclusions_are_checkout_relative(self):
        paths = module('check-path-rendering')
        paths.ROOT = self.root / 'tests' / 'checkout'
        self.assertFalse(paths.is_test_typescript(paths.ROOT / 'packages/src/index.ts'))
        self.assertTrue(paths.is_test_typescript(paths.ROOT / 'packages/tests/index.ts'))
        self.assertIn('SCRIPTS.rglob("*.py")', text('scripts/check-path-rendering.py'))

    def test_doc_status_checks_all_markers_and_identifier_boundaries(self):
        docs = module('check-doc-status')
        docs.DOCS = self.root / 'docs'
        docs.DOCS.mkdir()
        (self.root / 'source.rs').write_text('fn longer_symbol_suffix() {}\nfn shipped() {}')
        doc = docs.DOCS / 'design.md'
        # Markers name repo-relative paths, resolved from the working directory, exactly
        # as real docs do. An absolute path would carry a drive colon on Windows, which
        # the marker grammar (`path::symbol`) cannot hold, and this control also runs
        # there as the doc-status scan's planted violation.
        previous = os.getcwd()
        os.chdir(self.root)
        try:
            doc.write_text('**Status: NOT BUILT**\n<!-- built-when: source.rs::symbol -->\n')
            self.assertEqual(docs.main(), 0)
            doc.write_text(doc.read_text() + '<!-- built-when: source.rs::shipped -->\n')
            self.assertEqual(docs.main(), 1)
        finally:
            os.chdir(previous)

    def test_non_utf8_doc_is_readable(self):
        docs = module('check-doc-status')
        docs.DOCS = self.root / 'docs'
        docs.DOCS.mkdir()
        (docs.DOCS / 'design.md').write_bytes(b'**Status: SHIPPED**\n\xff')
        self.assertEqual(docs.main(), 0)

    def test_windows_skip_is_in_unchecked_verdict(self):
        source = text('scripts/gate.sh')
        start = source.index('if rustup target list')
        block = source[start:source.index('\nfi', start) + 3]
        self.executable('rustup', 'echo aarch64-apple-darwin')
        summary = shell_function('scripts/gate.sh', 'lane_verdict') + '\nlane_verdict'
        result = self.run_shell('record_arm() { :; }\n' + block + '\n' + summary)
        self.assertIn('GATE PASSED WITH UNCHECKED ARMS -- windows cross type-check', result.stdout.splitlines()[-1])
        self.assertRegex(source, r"else\s+printf '\\nGATE PASSED --")

    def test_probe_is_required_before_build_work(self):
        source = text('scripts/release-build.sh')
        self.assertLess(source.index('if [ -z "${PROBE:-}" ]'), source.index('cargo build --locked --release'))

    def test_endpoint_host_and_separator_drift_are_refused(self):
        endpoints = cast(Any, module('endpoint-hosts'))
        endpoints.ROOT = self.root
        endpoints.SOURCE_DIRS = [self.root]
        endpoints.MANIFEST = self.root / 'hosts'
        endpoints.DOMAIN_MANIFEST = self.root / 'domains'
        source = self.root / 'adapter.rs'
        source.write_text('const TOKEN_URL: &str = "https://provider.example/token";\n'
                          'const DOMAIN: &[u8] = b"cortexkit-credentials/control/v1";\n'
                          'const COOKIE: &[u8] = b"ck-control-cookie/v1";\n'
                          'const NOT_A_SEPARATOR: &[u8] = b"plain bytes v1";\n')
        # A separator without the `cortexkit-` prefix must be found too, and an
        # unrelated byte string must not be.
        self.assertEqual([value for _, value, _ in endpoints.discover_domains()],
                         ['ck-control-cookie/v1', 'cortexkit-credentials/control/v1'])
        endpoints.MANIFEST.write_text(endpoints.render(endpoints.discover()))
        endpoints.DOMAIN_MANIFEST.write_text(endpoints.render_domains(endpoints.discover_domains()))
        self.assertEqual(endpoints.main(), 0)
        source.write_text(source.read_text().replace('provider.example', 'attacker.example'))
        self.assertEqual(endpoints.main(), 1)
        source.write_text(source.read_text().replace('attacker.example', 'provider.example')
                          .replace('cortexkit-credentials/control/v1', 'cortexkit-credentials/control/v2'))
        self.assertEqual(endpoints.main(), 1)
        source.write_text(source.read_text()
                          .replace('cortexkit-credentials/control/v2', 'cortexkit-credentials/control/v1')
                          .replace('ck-control-cookie/v1', 'ck-control-cookie/v2'))
        self.assertEqual(endpoints.main(), 1)

    def test_tls_certificate_verify_context_is_pinned_and_update_is_stable(self):
        import sys
        from unittest.mock import patch
        endpoints = cast(Any, module('endpoint-hosts'))
        endpoints.ROOT = self.root
        endpoints.SOURCE_DIRS = [self.root]
        endpoints.MANIFEST = self.root / 'hosts'
        endpoints.DOMAIN_MANIFEST = self.root / 'domains'
        context = r'TLS 1.3, server CertificateVerify\0'
        (self.root / 'signing.rs').write_text(
            'const TOKEN_URL: &str = "https://provider.example/token";\n'
            f'pub const TLS_SERVER_CERTIFICATE_VERIFY_CONTEXT: &[u8] = b"{context}";\n'
            'const UNRELATED: &[u8] = b"TLS 1.3, unrelated context";\n')
        pinned = context.replace(' ', r'\x20')
        self.assertEqual(endpoints.discover_domains(), [('signing.rs', pinned, pinned)])
        with patch.object(sys, 'argv', ['endpoint-hosts.py', '--update']):
            self.assertEqual(endpoints.main(), 0)
            first = (endpoints.MANIFEST.read_bytes(), endpoints.DOMAIN_MANIFEST.read_bytes())
            self.assertEqual(endpoints.main(), 0)
        self.assertEqual((endpoints.MANIFEST.read_bytes(), endpoints.DOMAIN_MANIFEST.read_bytes()), first)
        with patch.object(sys, 'argv', ['endpoint-hosts.py']):
            self.assertEqual(endpoints.main(), 0)

    def test_login_catalog_hosts_must_match_manifest_and_be_canonical(self):
        endpoints = cast(Any, module('endpoint-hosts'))
        endpoints.ROOT = self.root
        endpoints.SOURCE_DIRS = [self.root]
        endpoints.MANIFEST = self.root / 'hosts'
        endpoints.DOMAIN_MANIFEST = self.root / 'domains'
        catalog = self.root / 'catalog.rs'
        source = (
            'const DOMAIN: &[u8] = b"ck-control-cookie/v1";\n'
            'pub const LOGIN_PROVIDERS: &[LoginProvider] = &[\n'
            '    LoginProvider {\n'
            '        key: "first",\n'
            '        hosts: &["api.example"],\n'
            '    },\n'
            '    LoginProvider {\n'
            '        key: "second",\n'
            '        hosts: &[],\n'
            '    },\n'
            '];\n'
            'pub const OTHER_PROVIDERS: &[LoginProvider] = &[\n'
            '    LoginProvider {\n'
            '        key: "other",\n'
            '        hosts: &["not-a-login.example"],\n'
            '    },\n'
            '];\n'
        )
        catalog.write_text(source)
        rows = endpoints.discover()
        self.assertEqual(rows, [('catalog.rs', 'LOGIN_first_001', 'api.example')])
        endpoints.MANIFEST.write_text(endpoints.render(rows))
        endpoints.DOMAIN_MANIFEST.write_text(endpoints.render_domains(endpoints.discover_domains()))
        self.assertEqual(endpoints.main(), 0)
        for drift in [source.replace('api.example', 'new.example'),
                      source.replace('hosts: &[]', 'hosts: &["new.example"]')]:
            catalog.write_text(drift)
            self.assertEqual(endpoints.main(), 1)
        for host in ['Api.example', 'https://api.example', 'api.example:443',
                     'api.example/path', '*.example']:
            with self.subTest(host=host):
                catalog.write_text(source.replace('api.example', host))
                with self.assertRaisesRegex(SystemExit, 'invalid login host'):
                    endpoints.discover()

    def test_uncovered_fixture_directory_is_refused(self):
        from unittest.mock import patch
        fixtures = module('check-fixture-line-endings')
        (self.root / 'a' / 'fixtures').mkdir(parents=True)
        attributes = self.root / '.gitattributes'
        attributes.write_text('a/fixtures/** -text\n')
        with patch.object(fixtures.subprocess, 'run', return_value=type('Result', (), {'stdout': os.fspath(self.root)})()):
            self.assertEqual(fixtures.main(), 0)
            (self.root / 'b' / 'fixtures').mkdir(parents=True)
            self.assertEqual(fixtures.main(), 1)

    def test_path_scan_refuses_planted_platform_rendering(self):
        paths = cast(Any, module('check-path-rendering'))
        paths.ROOT = self.root
        paths.SCRIPTS = self.root / 'scripts'
        paths.SCRIPTS.mkdir()
        source = paths.SCRIPTS / 'probe.py'
        source.write_text('rel = path.relative_to(root).as_posix()\n')
        (self.root / 'packages' / 'tests').mkdir(parents=True)
        (self.root / 'packages' / 'tests' / 'control.ts').write_text('')
        paths.TYPESCRIPT_GLOBS = ['packages/**/*.ts']
        self.assertEqual(paths.main(), 0)
        source.write_text('rel = str(path.relative_to(root))\n')
        self.assertEqual(paths.main(), 1)

    def test_inbound_mismatch_is_refused(self):
        block = shell_function('scripts/check-inbound-contracts.sh', 'compare')
        for ours, theirs, diagnostic in [
            ('wrong', 'expected', 'MISMATCH in control'),
            ('', 'expected', 'could not read control from fixture'),
            ('expected', '', 'could not read control from the spec'),
        ]:
            with self.subTest(ours=ours, theirs=theirs):
                result = self.run_shell('source_file=fixture; fail=0;\n' + block +
                                        f'\ncompare control "{ours}" "{theirs}"\n[ "$fail" = 1 ]')
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(diagnostic, result.stdout)

    def test_inbound_contracts_follow_apns_source_across_crate_split(self):
        script = text('scripts/check-inbound-contracts.sh')
        spec = self.root / 'spec.md'
        spec.write_text(' "sealed":"<base64 of version and ciphertext>"\n'
                        '"mutable-content":1\n'
                        'version : 1 byte\n'
                        'enc     : 32 bytes\n'
                        'ct      : N bytes includes the 16-byte tag\n')
        good = ('pub const SEALED_BLOB_KEY: &str = "sealed";\n'
                'pub const MUTABLE_CONTENT_KEY: &str = "mutable-content";\n'
                'pub const MIN_SEALED_LEN: usize = 1 + 32 + 16;\n')
        bad = good.replace('"sealed"', '"wrong"')
        core = self.root / 'crates/credentials-core/src/apns_submit.rs'
        providers = self.root / 'crates/claustrum-providers/src/apns_submit.rs'
        for path in (core, providers):
            path.parent.mkdir(parents=True)
        for layout, core_text, providers_text, expected, diagnostic in [
            ('unsplit', good, None, 0, 'all transcribed facts agree'),
            ('split', None, good, 0, 'all transcribed facts agree'),
            ('prefer providers', bad, good, 0, 'all transcribed facts agree'),
            ('reject providers mismatch', good, bad, 1, 'MISMATCH in sealed blob payload key'),
            ('missing source', None, None, 1, 'apns_submit.rs not found'),
        ]:
            with self.subTest(layout=layout):
                for path, contents in ((core, core_text), (providers, providers_text)):
                    if contents is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_text(contents)
                result = self.run_shell('set -- "$SPEC"\n' + script,
                                        env=dict(self.env, SPEC=str(spec)), cwd=self.root)
                self.assertEqual(result.returncode, expected, result.stdout)
                self.assertIn(diagnostic, result.stdout)

    def test_scan_self_control_must_execute_not_skip(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from unittest.mock import patch
        control = module('lib/scan_self_test')
        for stderr, expected in [('Ran 1 test\nOK\n', 0),
                                 ('Ran 1 test\nOK (skipped=1)\n', 2),
                                 ('Ran 0 tests\nOK\n', 2)]:
            result = subprocess.CompletedProcess([], 0, stdout='', stderr=stderr)
            with patch.object(control.subprocess, 'run', return_value=result), redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(control.check('fixture'), expected)


if __name__ == '__main__':
    unittest.main(verbosity=2)
