"""Two integration programs run at once, and nothing about them gets lost."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result


programs = load('test_programs', 'scripts/test_programs.py')
parts = load('test_parts', 'scripts/test-parts.py')

# Waits for the other program's file, so that it ends only when both run at the same time.
MEETS = '''
import os, sys, time
mine, other = sys.argv[1:]
open(mine, "w").close()
end = time.monotonic() + 60
while not os.path.exists(other):
    if time.monotonic() > end: sys.exit("nobody else ran")
    time.sleep(0.01)
print("test met ... ok")
'''


class TestPrograms(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def program(self, name, code, *arguments, integration=True):
        return programs.Program(name=name, header=f'     Running tests/{name}.rs (deps/{name}-0123456789abcdef)\n'.encode(),
                                command=[sys.executable, '-c', code, *map(os.fspath, arguments)],
                                folder=os.fspath(self.root), environment=dict(os.environ), integration=integration)

    def run_all(self, *given, at_once=None):
        output = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
        with contextlib.redirect_stdout(output):
            status = programs.run_programs(list(given), at_once)
        output.seek(0)
        return status, output.read()

    def test_two_programs_overlap_and_each_is_printed_whole(self):
        a, b = self.root / 'a', self.root / 'b'
        status, shown = self.run_all(self.program('first', MEETS, a, b), self.program('second', MEETS, b, a))
        self.assertEqual(status, 0, shown)
        for name in ('first', 'second'):
            self.assertIn(f'     Running tests/{name}.rs (deps/{name}-0123456789abcdef)\ntest met ... ok\n'
                          f'  [test progress] {name} ended\n', shown)
            self.assertIn(f'  [test progress] running {name}\n', shown)

    def test_every_program_runs_and_every_failure_is_named(self):
        fails = 'print("test good ... ok\\ntest m::bad ... FAILED\\ntest worse - should panic ... FAILED", flush=True); raise SystemExit(101)'
        killed = 'import os, signal; print("test cut ... ", end="", flush=True); os.kill(os.getpid(), signal.SIGKILL)'
        missing = self.program('missing', '')
        missing.command = [os.fspath(self.root / 'no-such-program')]
        fine = self.program('fine', 'print("test fine ... ok")')
        cases = {'fails': (self.program('fails', fails), 'fails ended with 101\n        m::bad\n        worse\n'),
                 'missing': (missing, 'missing could not start: ')}
        if os.name != 'nt':
            cases['killed'] = (self.program('killed', killed), f'killed was killed by signal {int(signal.SIGKILL)} (SIGKILL)\n')
        for name, (broken, expected) in cases.items():
            for order in ([broken, fine], [fine, broken]):
                with self.subTest(case=name, first=order[0].name):
                    broken.problem, broken.failed_tests = '', []
                    status, shown = self.run_all(*order)
                    self.assertEqual(status, 101, shown)
                    self.assertIn('test fine ... ok\n', shown)
                    self.assertIn(f'\nerror: 1 of 2 test programs failed:\n    {expected}', shown)
        for broken, _ in cases.values():
            broken.problem, broken.failed_tests = '', []
        status, shown = self.run_all(fine, *(broken for broken, _ in cases.values()))
        self.assertEqual(status, 101)
        self.assertIn(f'error: {len(cases)} of {len(cases) + 1} test programs failed:', shown)

    def test_unit_programs_and_the_listed_ones_run_alone(self):
        # Each program refuses when another one's file is there while it runs.
        lonely = '''
import os, sys, time
if os.listdir("."): sys.exit("somebody else runs")
open(sys.argv[1], "w").close(); time.sleep(0.05); os.remove(sys.argv[1])
'''
        name = next(iter(programs.RUNS_ALONE))
        given = [self.program('other', lonely, 'other'), self.program(name, lonely, name),
                 self.program('core', lonely, 'core', integration=False), self.program('daemon', lonely, 'daemon', integration=False)]
        status, shown = self.run_all(*given)
        self.assertEqual(status, 0, shown)
        self.assertEqual(re.findall(r'\] running (\S+)', shown), ['core', 'daemon', name, 'other'])

    def test_a_program_that_leaves_a_process_behind_still_ends(self):
        leaves = 'import subprocess, sys; subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"]); print("test left ... ok")'
        with patch.object(programs, 'SECONDS_FOR_THE_REST', 1):
            status, shown = self.run_all(self.program('leaves', leaves))
        self.assertEqual(status, 0, shown)
        self.assertIn('test left ... ok\n', shown)

    @unittest.skipIf(os.name == 'nt', 'the stand-in for Cargo is a POSIX script')
    def test_cargo_starts_every_program_with_its_own_folder_and_environment(self):
        stand_in = self.root / 'cargo'
        # Like Cargo: build output, an announcement, then the runner in the package's folder.
        stand_in.write_text(f'''#!{sys.executable}
import json, os, subprocess, sys
print("   Compiling something", flush=True)
if "broken" in sys.argv: sys.exit("error: could not compile")
runner = json.loads(sys.argv[sys.argv.index("--config") + 1].split("runner=")[1])
for kind, name in (("tests/", "one"), ("unittests src/", "two")):
    print(f"\\x1b[1m\\x1b[92m     Running\\x1b[0m {{kind}}{{name}}.rs (deps/{{name}}-0123456789abcdef)", file=sys.stderr, flush=True)
    os.makedirs(name, exist_ok=True)
    subprocess.run([*runner, os.path.abspath(name) + "-0123456789abcdef"], cwd=name, env=dict(os.environ, CARGO_PKG_NAME=name), check=True)
''')
        compiler = self.root / 'rustc'
        compiler.write_text('#!/bin/sh\necho "host: made-up-host"\n')
        for path in (stand_in, compiler):
            path.chmod(0o755)
        for name in ('one', 'two'):
            program = self.root / f'{name}-0123456789abcdef'
            program.write_text('#!/bin/sh\necho "test $(basename "$PWD") $CARGO_PKG_NAME ... ok"\n')
            program.chmod(0o755)
        code = 'import sys; sys.path.insert(0, sys.argv[1]); import test_programs; sys.exit(test_programs.run(["cargo", *sys.argv[2:]]))'
        env = dict(os.environ, PATH=f'{self.root}{os.pathsep}{os.environ["PATH"]}')
        result = subprocess.run([sys.executable, '-c', code, os.fspath(ROOT / 'scripts'), 'test'], cwd=self.root, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        # The unit program runs first and alone. Nothing is announced before it runs.
        self.assertEqual(re.sub(r'\x1b\[[0-9;]*m', '', result.stdout).splitlines(), [
            '   Compiling something',
            '  [test progress] running two', '     Running unittests src/two.rs (deps/two-0123456789abcdef)', 'test two two ... ok',
            '  [test progress] two ended',
            '  [test progress] running one', '     Running tests/one.rs (deps/one-0123456789abcdef)', 'test one one ... ok',
            '  [test progress] one ended'])
        result = subprocess.run([sys.executable, '-c', code, os.fspath(ROOT / 'scripts'), 'test', 'broken'], cwd=self.root, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertNotIn('Running', result.stdout)

    def test_one_at_a_time_is_plain_cargo_test(self):
        plain = ['cargo', 'test', '--locked', '--no-fail-fast']
        done, packages = subprocess.CompletedProcess([], 7), parts.workspace()
        for arguments, at_once, paired in ((['run', 'all'], 2, True), (['run', 'all'], 1, False),
                                           (['run', 'all', '--one-at-a-time'], 2, False),
                                           (['run', 'module-unit'], 2, False), (['run', 'module-integration'], 2, True)):
            with self.subTest(arguments=arguments, at_once=at_once), patch.object(programs, 'AT_ONCE', at_once), \
                    patch.object(parts, 'test_programs', programs), patch.object(programs, 'run', return_value=9) as run, \
                    patch.object(parts.subprocess, 'run', return_value=done) as cargo, \
                    patch.object(parts, 'workspace', return_value=packages), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(parts.main(arguments), 9 if paired else 7)
                used, unused = (run, cargo) if paired else (cargo, run)
                unused.assert_not_called()
                command = used.call_args.args[0]
                self.assertEqual(command[:4], plain)
                self.assertEqual(command[4:], parts.cargo_arguments(arguments[1], packages))

    def test_the_list_of_lonely_programs_is_current(self):
        targets = {target['name'].replace('-', '_') for package in parts.workspace()
                   for target in package['targets'] if target['kind'] == ['test']}
        self.assertLessEqual(set(programs.RUNS_ALONE), targets, 'a listed program is gone')
        for name, reason in programs.RUNS_ALONE.items():
            self.assertGreater(len(reason), 20, name)
        # A listener on a chosen port needs no entry; one on a fixed port does.
        fixed = re.compile(r'''bind\(\(?\s*(?:"127\.0\.0\.1:[1-9]|"localhost:[1-9]|[\w:]*LOCALHOST,\s*[1-9])''')
        self.assertTrue(fixed.search('TcpListener::bind("127.0.0.1:1456")'))
        self.assertTrue(fixed.search('TcpListener::bind((Ipv4Addr::LOCALHOST, 8080))'))
        self.assertFalse(fixed.search('TcpListener::bind((Ipv4Addr::LOCALHOST, 0))'))
        for source in ROOT.glob('crates/*/tests/**/*.rs'):
            if fixed.search(source.read_text(encoding='utf-8')):
                self.assertIn(source.stem, programs.RUNS_ALONE, f'{source.relative_to(ROOT).as_posix()} takes a fixed port')


if __name__ == '__main__':
    unittest.main()
