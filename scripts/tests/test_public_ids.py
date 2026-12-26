"""Keep real Fonso IDs out of tracked files without publishing a list of live IDs."""

import os
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
ID = re.compile(rb"agent_([0-9a-f]{8}(?:[0-9a-f]{8})?)(?![0-9a-fA-F])")
# The fixed examples cover imported recordings and pairs with identical suffixes.
EXAMPLES = {
    b"0123456789abcdef", b"4444444444444444", b"5555555555555555", b"ffffffffffffffff",
    b"f1f2f3f4f5f6f7f8", b"f8f7f6f5f4f3f2f1", b"111111111111d01e", b"9999999999994444",
}


def unknown_id(data):
    return any(not suffix.startswith(b"000000") and suffix not in EXAMPLES
               for suffix in ID.findall(data))


class PublicIds(unittest.TestCase):
    def test_examples_and_both_lengths(self):
        for suffix in (b"13579bdf", b"13579bdf2468ace0"):
            self.assertTrue(unknown_id(b'["--agent","agent_' + suffix + b'"]'))
        self.assertFalse(unknown_id(b"agent_00000001 and agent_0000000000000002"))
        self.assertFalse(unknown_id(b"agent_0123456789abcdef"))

    def test_only_synthetic_ids_are_tracked(self):
        paths = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).split(b'\0')
        self.assertIn(b'Cargo.toml', paths)
        problems = []
        for name in filter(None, paths):
            path = ROOT / os.fsdecode(name)
            data = os.fsencode(os.readlink(path)) if path.is_symlink() else path.read_bytes()
            if unknown_id(name) or unknown_id(data):
                problems.append(ID.sub(b'agent_<redacted>', name).decode('utf-8', 'replace'))
        self.assertFalse(problems, f'Use synthetic Fonso IDs with six leading zeros in {problems}')


if __name__ == '__main__':
    unittest.main()
