#!/usr/bin/env python3
"""Exercise diff scope and release refusals without building or placing a vault."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_script_contracts import CAUSES, CAUSES_BYTES, commit_causes

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('fast_check', ROOT / 'scripts/fast-check.py')
assert spec is not None and spec.loader is not None
fast = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fast)


class FastScope(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git('init', '-q')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'user.name', 'Test')
        self.packages = []
        for name in ('core', 'module', 'client'):
            path = self.root / 'crates' / name / 'Cargo.toml'
            path.parent.mkdir(parents=True)
            path.write_text('initial\n')
            self.packages.append({'id': name, 'name': name, 'manifest_path': os.fspath(path)})
        self.git('add', '.')
        self.git('commit', '-qm', 'initial')
        self.base = self.git('rev-parse', 'HEAD').strip()
        self.metadata = {'packages': self.packages, 'workspace_members': ['core', 'module', 'client']}

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, text=True)

    def scope(self):
        with patch.object(fast, 'ROOT', self.root):
            return fast.scope(self.base, self.metadata)[0]

    def test_committed_staged_unstaged_and_untracked_files_select_crates(self):
        (self.root / 'crates/core/Cargo.toml').write_text('committed\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'core change')
        (self.root / 'crates/module/Cargo.toml').write_text('staged\n')
        self.git('add', '.')
        (self.root / 'crates/client/new.rs').write_text('untracked\n')
        self.assertEqual(self.scope(), ['client', 'core', 'module'])
        (self.root / 'crates/module/Cargo.toml').write_text('unstaged\n')
        self.assertEqual(self.scope(), ['client', 'core', 'module'])

    def test_rename_and_deletion_include_old_crate(self):
        self.git('mv', 'crates/core/Cargo.toml', 'crates/client/renamed')
        (self.root / 'crates/module/Cargo.toml').unlink()
        self.assertEqual(self.scope(), ['client', 'core', 'module'])

    def test_shared_lock_selects_all_but_docs_do_not(self):
        (self.root / 'README.md').write_text('docs only')
        self.assertEqual(self.scope(), [])
        (self.root / 'Cargo.lock').write_text('shared')
        self.assertEqual(self.scope(), ['client', 'core', 'module'])

    def test_zero_test_and_runtime_skip_are_refused(self):
        with contextlib.redirect_stdout(io.StringIO()):
            for message in ('test result: ok. 0 passed', 'SKIPPING arm\ntest result: ok. 1 passed', ''):
                with self.subTest(message=message), self.assertRaises(RuntimeError):
                    fast.run('probe', ['printf', '%s', message], tests=True)
            fast.run('probe', ['printf', 'test result: ok. 1 passed\n'], tests=True)

    def test_bun_counts_passes_once_and_does_not_count_skips(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(fast, 'receipt') as receipt:
            for passed, skipped in [(96, 0), (3, 2), (0, 2)]:
                summary = (f' {passed} pass\n {skipped} skip\n 0 fail\n'
                           f'Ran {passed + skipped} tests across 4 files. [157.00ms]\n')
                with self.subTest(passed=passed, skipped=skipped):
                    if passed:
                        fast.run('probe', ['printf', '%s', summary], tests=True)
                        self.assertEqual(receipt.call_args.args[2], passed)
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'no passing tests'):
                            fast.run('probe', ['printf', '%s', summary], tests=True)

    def test_the_daemon_tests_are_the_library_built_for_testing(self):
        def artifact(name, kind, test, path):
            return json.dumps({'reason': 'compiler-artifact', 'target': {'name': name, 'kind': [kind]},
                               'profile': {'test': test}, 'executable': path})
        messages = [artifact('claustrum_daemon', 'lib', False, None), artifact('claustrum_cli', 'lib', True, '/cli'),
                    artifact('claustrum_daemon', 'lib', True, '/daemon'), '{"reason":"build-finished","success":true}']
        self.assertEqual(fast.library_tests('claustrum_daemon', '\n'.join(messages)), '/daemon')
        with self.assertRaisesRegex(RuntimeError, 'expected one unit-test program'):
            fast.library_tests('claustrum_daemon', '\n'.join(messages[:2]))

    def test_a_change_in_one_vault_crate_selects_all_four(self):
        packages = [dict(id=name, name=name, manifest_path=str(self.root / 'crates' / name / 'Cargo.toml'))
                    for name in (*fast.VAULT_CRATES, 'credentials-core')]
        metadata = dict(packages=packages, workspace_members=[package['name'] for package in packages])
        for crate in fast.VAULT_CRATES:
            with patch.object(fast, 'ROOT', self.root), \
                    patch.object(fast, 'output', side_effect=[f'crates/{crate}/src/x.rs\0', '']):
                self.assertEqual(fast.scope('base', metadata)[0], sorted(fast.VAULT_CRATES))

    def test_missing_or_unselected_critical_protection_is_refused(self):
        with patch.object(fast, 'REQUIRED_DAEMON_TESTS', ['credential_get_request_key_set_is_pinned']), \
                patch.object(fast, 'DAEMON_FILTERS', ['wire']):
            with self.assertRaisesRegex(RuntimeError, 'missing or not selected'):
                fast.verify_registration(['tests::unrelated_wire_test'])
            with self.assertRaisesRegex(RuntimeError, 'missing or not selected'):
                fast.verify_registration(['tests::credential_get_request_key_set_is_pinned'])
            with patch.object(fast, 'DAEMON_FILTERS', ['key_set']):
                fast.verify_registration(['tests::credential_get_request_key_set_is_pinned'])

    def test_every_shared_typescript_setting_selects_the_package_suite(self):
        def commands(path):
            ran = []
            with patch.object(fast, 'run', lambda label, command, **kwargs: ran.append(command[1:])), \
                    patch.object(fast, 'output', return_value='1.0'), contextlib.redirect_stdout(io.StringIO()):
                fast.typescript_checks([path])
            self.assertIn(['run', 'typecheck'], ran)
            return ran

        # The files that the package's own settings build on, read from the settings.
        shared, waiting = set(), [ROOT / 'packages/client/tsconfig.build.json']
        while waiting:
            path = waiting.pop()
            shared.add(path.relative_to(ROOT).as_posix())
            if base := json.loads(path.read_text(encoding='utf-8')).get('extends'):
                waiting.append((path.parent / base).resolve())
        self.assertIn('tsconfig.base.json', shared)
        for path in sorted(shared | {'package.json', 'bun.lock'}):
            with self.subTest(changed=path):
                self.assertTrue((ROOT / path).is_file())
                self.assertIn(['run', 'test:hermetic'], commands(path))
        for path in ('docs/operator-runbook.md', 'crates/credentials-core/src/lib.rs'):
            self.assertNotIn(['run', 'test:hermetic'], commands(path))


class ReleaseFastPath(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'scripts/lib').mkdir(parents=True)
        shutil.copy2(ROOT / 'scripts/release-build.sh', self.root / 'scripts/release-build.sh')
        shutil.copy2(ROOT / 'scripts/lib/ckdev-binary.sh', self.root / 'scripts/lib/ckdev-binary.sh')
        (self.root / 'scripts/fast-check.sh').write_text('echo fast-check >> "$HOME/calls"\nexit "${CHECK_RC:-0}"\n')
        # The builder counts debug-only source seams against its pinned number. Writing
        # exactly that many inert lines lets the real count check run in this fixture
        # instead of stubbing the refusal away. One plain line plus combined forms covers
        # both spellings the scan must match.
        pinned = re.search(r'^KNOWN_DEBUG_SEAMS=(\d+)$',
                           (ROOT / 'scripts/release-build.sh').read_text(), re.M)
        source = self.root / 'crates/example/src/seams.rs'
        source.parent.mkdir(parents=True)
        source.write_text('cfg(debug_assertions)\n'
                          + 'cfg(all(debug_assertions, feature = "x"))\n' * (int(pinned.group(1)) - 1))
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        sha = commit_causes(self.root)
        real_git = shutil.which('git')
        assert real_git is not None
        (self.root / 'printed-causes').write_bytes(CAUSES_BYTES)
        self.env = dict(os.environ, HOME=os.fspath(self.root), PROBE='none: hermetic policy test',
                        PATH=os.fspath(self.bin) + ':' + os.environ['PATH'], REAL_GIT=real_git, FIXTURE_SHA=sha)
        self.executable('git', '''case "$*" in
          'status --porcelain') [ "${DIRTY:-0}" = 0 ] || echo ' M dirty';;
          'status --short') echo ' M dirty';;
          'symbolic-ref -q --short HEAD') echo feature;;
          'fetch --quiet origin master') exit 0;;
          'merge-base --is-ancestor '*) exit "${ANCESTOR_RC:-1}";;
          'rev-parse --verify origin/master') printf '%040d\n' 2;;
          'rev-parse HEAD') echo "$FIXTURE_SHA";;
          'rev-parse --short '*) echo 1234567;;
          'cat-file blob '*) exec "$REAL_GIT" "$@";;
          *) echo "unexpected git: $*" >&2; exit 90;; esac''')
        self.executable('cargo', r'''echo "cargo $*" >> "$HOME/calls"
          if [ "$1" = build ]; then
            mkdir -p target/stamped/release
            for bin in ck-auth ck-claustrum; do
              {
                printf '#!/bin/bash\nbin=%s\n' "$bin"
                cat <<'BINARY'
case "$*" in
  --version) echo "$bin ($FIXTURE_SHA)" ;;
  --causes) if [ "${BAD_CAUSES:-}" = "$bin" ]; then
              printf '%s' "$(< "$HOME/printed-causes")"
            else
              cat "$HOME/printed-causes"
            fi ;;
  *) exit 99 ;;
esac
BINARY
              } > "target/stamped/release/$bin"
              chmod +x "target/stamped/release/$bin"
            done
          else echo 'test result: ok. 9 passed'; fi''')
        self.executable('codesign', '''echo "codesign $*" >> "$HOME/calls"
          if [ "$1" = -dv ]; then
            echo "Identifier=${IDENTIFIER:-$(basename "${@: -1}")}" >&2
            echo "flags=${RUNTIME:-runtime}" >&2
          fi''')

    def executable(self, name, body):
        path = self.bin / name
        path.write_text('#!/usr/bin/env bash\nset -euo pipefail\n' + body + '\n')
        path.chmod(0o755)

    def release(self, *args, **env):
        return subprocess.run(['bash', 'scripts/release-build.sh', *args], cwd=self.root,
                              env=dict(self.env, **env), text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=15)

    def calls(self):
        path = self.root / 'calls'
        return path.read_text() if path.exists() else ''

    def test_fast_accepts_clean_local_commit_and_records_ancestry(self):
        result = self.release('--fast')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(self.calls().startswith('fast-check\ncargo build'), self.calls())
        self.assertNotIn('cargo test', self.calls())
        info = next((self.root / 'target/staged').glob('*/build-info.txt')).read_text()
        self.assertIn('fast_path=1\non_origin_master=false', info)
        self.assertIn('staged daemon/admin verification was NOT run', result.stdout)
        self.assertEqual({path.name for path in (self.root / 'target/staged' / self.env['FIXTURE_SHA']).iterdir()},
                         {'ck-auth', 'ck-auth.sha256', 'ck-claustrum', 'ck-claustrum.sha256', 'build-info.txt'})

    def test_local_stage_refuses_either_binary_printing_wrong_causes_bytes(self):
        for binary in ('ck-auth', 'ck-claustrum'):
            with self.subTest(binary=binary):
                result = self.release('--fast', BAD_CAUSES=binary)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f'{binary} --causes does not emit the committed {CAUSES} bytes', result.stdout)

    def test_default_retains_branch_and_ancestry_refusals(self):
        result = self.release()
        self.assertIn('not master', result.stdout)
        result = self.release(CK_RELEASE_ALLOW_BRANCH='1')
        self.assertIn('not an ancestor', result.stdout)
        self.assertEqual(self.calls(), '')

    def test_default_runs_artifact_suites(self):
        result = self.release(CK_RELEASE_ALLOW_BRANCH='1', ANCESTOR_RC='0')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(self.calls().startswith('cargo build'), self.calls())
        self.assertIn('--test real_daemon_e2e', self.calls())
        self.assertIn('--test cli_admin', self.calls())
        info = next((self.root / 'target/staged').glob('*/build-info.txt')).read_text()
        self.assertIn('fast_path=0\non_origin_master=true', info)

    def test_dirty_and_missing_probe_refuse_before_checks_or_build(self):
        for env in ({'DIRTY': '1'}, {'PROBE': ''}):
            with self.subTest(env=env):
                result = self.release('--fast', **env)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(self.calls(), '')

    def test_failed_fast_check_refuses_before_build(self):
        result = self.release('--fast', CHECK_RC='1')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.calls(), 'fast-check\n')

    def test_fast_refuses_missing_runtime_and_wrong_identifier(self):
        for env, reason in (({'RUNTIME': 'none'}, 'without the hardened runtime'),
                            ({'IDENTIFIER': 'wrong'}, 'wrong signing identifier')):
            with self.subTest(env=env):
                result = self.release('--fast', **env)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(reason, result.stdout)


if __name__ == '__main__':
    unittest.main()
