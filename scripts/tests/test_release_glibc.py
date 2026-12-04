"""Exercise the Linux release glibc gate with GNU readelf text fixtures."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECKER = Path(__file__).resolve().parents[1] / 'check-release-glibc.py'
NEEDS_2_28 = '''\
Version needs section '.gnu.version_r' contains 1 entry:
 Addr: 0x0000000000001000  Offset: 0x001000  Link: 7 (.dynstr)
  0x0000: Version: 1  File: libc.so.6  Cnt: 2
  0x0010:   Name: GLIBC_2.9  Flags: none  Version: 3
  0x0020:   Name: GLIBC_2.28  Flags: none  Version: 2
'''
NEEDS_2_38 = '''\
Version needs section '.gnu.version_r' contains 1 entry:
 Addr: 0x0000000000001000  Offset: 0x001000  Link: 7 (.dynstr)
  0x0000: Version: 1  File: libc.so.6  Cnt: 1
  0x0010:   Name: GLIBC_2.38  Flags: none  Version: 2
'''
NEEDS_WEAK_2_39 = '''\
Version needs section '.gnu.version_r' contains 1 entry:
 Addr: 0x0000000000001000  Offset: 0x001000  Link: 7 (.dynstr)
  0x0000: Version: 1  File: libc.so.6  Cnt: 1
  0x0010:   Name: GLIBC_2.39  Flags: WEAK  Version: 2
'''
DEFINES_2_39 = '''\
Version definition section '.gnu.version_d' contains 2 entries:
 Addr: 0x0000000000000f00  Offset: 0x000f00  Link: 7 (.dynstr)
  0x0000: Rev: 1  Flags: BASE  Index: 1  Cnt: 1  Name: ck-claustrum
  0x001c: Rev: 1  Flags: none  Index: 4  Cnt: 1  Name: GLIBC_2.39

'''


class ReleaseGlibcTests(unittest.TestCase):
    def run_checker(self, **fixtures):
        with tempfile.TemporaryDirectory() as workdir:
            path = Path(workdir)
            readelf = path / 'readelf'
            readelf.write_text('''#!/bin/bash
[[ "$LC_ALL" == C && "$#" == 4 && "$1" == --wide && "$2" == --version-info && "$3" == -- ]] || exit 99
exec cat -- "$4"
''')
            readelf.chmod(0o700)
            for name, output in fixtures.items():
                (path / name).write_text(output)
            env = dict(os.environ, PATH=workdir + os.pathsep + os.environ['PATH'], LC_ALL='POSIX')
            return subprocess.run([sys.executable, str(CHECKER), *fixtures], cwd=workdir,
                                  env=env, capture_output=True, text=True, timeout=10)

    def test_accepts_glibc_2_28_and_compares_versions_numerically(self):
        result = self.run_checker(**{'ck-claustrum': NEEDS_2_28})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'ck-claustrum: requires GLIBC_2.28 (limit GLIBC_2.28)')

    def test_rejects_non_weak_glibc_2_38_in_the_second_binary(self):
        result = self.run_checker(**{'ck-claustrum': NEEDS_2_28, 'ck-auth': NEEDS_2_38})
        self.assertEqual(result.returncode, 1, result)
        self.assertIn('ck-claustrum: requires GLIBC_2.28', result.stdout)
        self.assertIn('ck-auth: requires GLIBC_2.38 (limit GLIBC_2.28)', result.stdout)
        self.assertEqual(result.stderr.strip(), 'release glibc check: glibc requirement exceeds GLIBC_2.28: ck-auth')

    def test_rejects_weak_glibc_2_39(self):
        result = self.run_checker(**{'ck-claustrum': NEEDS_WEAK_2_39})
        self.assertEqual(result.returncode, 1, result)
        self.assertIn('ck-claustrum: requires GLIBC_2.39 (limit GLIBC_2.28)', result.stdout)
        self.assertIn('glibc requirement exceeds GLIBC_2.28: ck-claustrum', result.stderr)

    def test_ignores_glibc_definitions(self):
        result = self.run_checker(**{'ck-claustrum': DEFINES_2_39 + NEEDS_2_28})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'ck-claustrum: requires GLIBC_2.28 (limit GLIBC_2.28)')
