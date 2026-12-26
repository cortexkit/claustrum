"""A CI step that is stopped names the tests that were still running."""
import os
from pathlib import Path
import re
import signal
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ['bash', 'scripts/ci-test-step.sh']
SLOW = 'has been running for over 60 seconds'
HEAD = r'     Running tests/a.rs (target/debug/deps/the_program-0123456789abcdef)\n'
LANE = '  [test progress] '


@unittest.skipIf(os.name == 'nt', 'the stand-in commands and their signals are POSIX')
class CiTestStep(unittest.TestCase):
    def test_a_stopped_step_names_exactly_the_tests_that_still_ran(self):
        cases = {
            # Several test threads: a slow test is named once and finishes on its own line.
            'threads': (HEAD + rf'test m::slow {SLOW}\ntest m::hung {SLOW}\ntest m::slow ... ok\ntest quick ... ok\n',
                        ['the_program: m::hung']),
            # One thread: the name comes first and the result later, on the same line.
            'one thread': (HEAD + r'test done ... ok\ntest hung ... ', ['the_program: hung']),
            'one thread, with output': (HEAD + r'test done ... text\nok\ntest hung ... text\nmore\n', ['the_program: hung']),
            # What the Windows lane reports while it keeps the output back.
            'windows lane': (rf'{LANE}running b.exe\n{LANE}b.exe: m::slow running for over 60 seconds\n'
                             rf'{LANE}b.exe: m::hung running for over 60 seconds\n{LANE}b.exe: m::slow finished\n', ['b: m::hung']),
            # Two programs at once. The first one's output is printed after it ended; the
            # third runs, but no test in it has taken a minute yet.
            'two at once': (rf'{LANE}running first\n{LANE}running second\n{LANE}first: m::slow running for over 60 seconds\n'
                            rf'{LANE}second: m::hung running for over 60 seconds\n{LANE}first: m::slow finished\n'
                            rf'     Running tests/a.rs (target/debug/deps/first-0123456789abcdef)\ntest m::slow {SLOW}\n'
                            rf'test m::slow ... ok\ntest result: ok.\n{LANE}first ended\n{LANE}running third\n',
                            ['second: m::hung', 'third, no test in it for a minute']),
            # A crash leaves no result line, so the end that the runner reports must count.
            'a crashed program': (rf'{LANE}running first\n{LANE}first: m::cut running for over 60 seconds\n'
                                  rf'     Running tests/a.rs (target/debug/deps/first-0123456789abcdef)\ntest m::cut {SLOW}\n{LANE}first ended\n', []),
            'an earlier program': (HEAD + rf'test old {SLOW}\ntest result: FAILED.\n' + HEAD, ['the_program, no test in it for a minute']),
        }
        for name, (output, expected) in cases.items():
            for ending, status in (('the step reached its limit', 124), ('the step was cancelled', 124)):
                with self.subTest(case=name, ending=ending):
                    limit = '0.02' if 'limit' in ending else '5'
                    step = subprocess.Popen([*WRAPPER, limit, 'bash', '-c', 'printf "$0"; echo READY >&2; sleep 60', output],
                                            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                    seen = ''
                    if 'cancelled' in ending:
                        while 'READY' not in seen:
                            seen += step.stdout.read(1)
                        # The script replaces itself, so a signal to the step's process arrives.
                        step.send_signal(signal.SIGINT)
                    seen += step.communicate(timeout=30)[0]
                    self.assertEqual(step.returncode, status, seen)
                    self.assertIn(f'=== {ending}', seen)
                    self.assertEqual(re.findall(r'STILL RUNNING: (.*) \(for', seen), expected, seen)
        # A command that ends by itself keeps its own status and adds nothing to its output.
        for status in (0, 3):
            step = subprocess.run([*WRAPPER, '5', 'bash', '-c', f'echo "test a ... ok"; exit {status}'],
                                  cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
            self.assertEqual((step.returncode, step.stdout), (status, 'test a ... ok\n'))


if __name__ == '__main__':
    unittest.main()
