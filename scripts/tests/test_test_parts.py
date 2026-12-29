"""Every package and test target runs in exactly one job of each platform.

GitHub spreads the tests over several jobs or steps, and nothing in a green run shows a test
that no job ran. These tests compare the workflows with `cargo metadata`.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
CI = '.github/workflows/ci.yml'
RELEASE = '.github/workflows/release.yml'

# Targets that a step names as well, besides the one job that runs them with everything
# else. Each needs a reason: a second run costs every train its time.
ALSO_NAMED = {
    'native_store': 'its ignored tests need a key store that the step prepares',
    'real_daemon_e2e': 'its ignored tests need a built ck-subc and run one at a time',
    'cli_admin': 'one ignored test builds the release program',
    'v012_release_compat': 'its ignored test downloads a released program',
    'kill9_mid_refresh': 'compiles to nothing without kill9-test-seam',
    'rotate_crash_cut': 'compiles to nothing without rotate-test-seam',
    'login_crash_cut': 'compiles to nothing without login-test-seam',
    'key_verify_takes_nothing': 'compiles to nothing without migration-tools',
    'import_picker': 'compiles to nothing without import-prompt-seam',
    'windows_runtime': 'runs again with windows-runtime-test-seam, one test at a time',
}

# Programs that `--all-targets` leaves out because they need a feature. They hold no tests
# of their own; the named tests start them.
FEATURE_PROGRAMS = {
    'ck_key_verify': 'key_verify_takes_nothing',
    'kill9_refresh_helper': 'kill9_mid_refresh',
    'login_cut_helper': 'login_crash_cut',
    'rotate_cut_helper': 'rotate_crash_cut',
    'ckdev-claustrum-consumer': 'real_daemon_e2e',
}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


parts = load('test_parts', 'scripts/test-parts.py')
gates = load('workflow_gates', 'scripts/lib/workflow-gates.py')


def job(path, name):
    return gates.parse_workflow(os.fspath(ROOT / path))['jobs'][name]


def entries_of(path, name):
    """The jobs of a matrix that run tests or checks."""
    if path == CI:
        return job(path, name)['strategy']['matrix']['include']
    # The rehearsal's matrix is put together by a step of `prepare`.
    step = next(step for step in job(RELEASE, 'prepare')['steps'] if step.get('id') == 'legs')
    listed = json.loads(re.search(r"<<'JSON'\n(.*?)\nJSON\n", step['run'], re.S)[1])
    return [{key: 'true' if value is True else str(value) for key, value in entry.items()} for entry in listed]


def platforms(path, name):
    """The parts that the jobs of each platform run."""
    result = {}
    for entry in entries_of(path, name):
        result.setdefault(entry['os'], [])
        if 'tests' in entry:
            result[entry['os']].append(entry['tests'])
    return result


def problems(chosen, packages):
    """What the parts of one platform leave out or run twice."""
    selected = [target for part in chosen for target in parts.targets(part, packages)]
    found = []
    for package in packages:
        for target in package['targets']:
            kind = target['kind'][0]
            if kind == 'custom-build':
                continue
            count = selected.count((package['name'], kind, target['name']))
            if count != 1:
                found.append(f"{package['name']}: {kind} {target['name']} runs in {count} jobs")
    return found


def package(name, *targets, dependencies=()):
    return {'name': name, 'dependencies': list(dependencies),
            'targets': [{'kind': [kind], 'name': target, 'test': True} for kind, target in targets]}


def disabled_test_programs(text, packages):
    # Some guides come from other projects. Only check binaries declared in our Cargo metadata.
    disabled = {target['name'] for package in packages for target in package['targets']
                if target['kind'] == ['bin'] and not target['test']}
    for line in text.replace('\\\n', ' ').splitlines():
        if re.search(r'\bcargo\s+test\b', line):
            for name in re.findall(r'''--bin(?:=|\s+)["']?([\w-]+)''', line):
                if name in disabled:
                    yield name


class TestParts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packages = parts.workspace()

    def test_sample_guides_do_not_send_readers_to_programs_without_tests(self):
        # Commands aimed at ck-auth or ck-claustrum can pass without running a single test.
        # The tests that generate the samples belong to their libraries instead.
        guides = sorted((ROOT / 'crates/credentials-module/tests/fixtures').rglob('README.md'))
        self.assertTrue(guides)
        errors = [f'{guide.relative_to(ROOT)}: {name}' for guide in guides
                  for name in disabled_test_programs(guide.read_text(encoding='utf-8'), self.packages)]
        self.assertFalse(errors, '\n'.join(errors))

    def test_detects_a_disabled_target_in_a_continued_command(self):
        example = package('sample', ('bin', 'launcher'), ('bin', 'producer'))
        example['targets'][0]['test'] = False
        text = ('cargo build --bin launcher\n'
                'EMIT=1 cargo test -p sample \\\n  --bin launcher record_cases\n'
                'cargo test --bin=producer --bin=launcher --bin elsewhere\n'
                'cargo test --bin "launcher"\n')
        self.assertEqual(list(disabled_test_programs(text, [example])), ['launcher'] * 3)

    def test_every_target_runs_in_exactly_one_job_of_each_platform(self):
        jobs = {**platforms(CI, 'test'), **platforms(RELEASE, 'assets')}
        intel = job(RELEASE, 'intel_proof')
        jobs['darwin-x64'] = [part for step in intel['steps']
                              for part in re.findall(r'python3 scripts/test-parts\.py run (\S+)', step.get('run', ''))]
        self.assertEqual(jobs['darwin-x64'], jobs['macos'])
        self.assertEqual(set(jobs), {'ubuntu', 'windows', 'macos', 'linux-arm64', 'windows-arm64', 'darwin-x64'})
        for platform, chosen in jobs.items():
            with self.subTest(platform=platform, parts=chosen):
                self.assertEqual(problems(chosen, self.packages), [])

    def test_intel_job_runs_the_required_ignored_real_daemon_tests(self):
        steps = job(RELEASE, 'intel_proof')['steps']
        e2e, = [step for step in steps if '--test real_daemon_e2e' in step.get('run', '')]
        self.assertIn('-- --ignored --test-threads=1', e2e['run'])
        self.assertEqual(e2e['env']['CRED_REQUIRE_DAEMON'], '1')
        self.assertNotIn('if', e2e)
        self.assertNotIn('continue-on-error', e2e)
        checkout, = [step for step in steps if step.get('with', {}).get('repository') == 'cortexkit/subconscious']
        self.assertEqual(checkout['with']['path'], 'subconscious')
        self.assertEqual(checkout['with']['persist-credentials'], 'false')
        self.assertLess(steps.index(checkout), steps.index(e2e))

    def test_new_packages_and_test_files_are_never_left_out(self):
        new_file = {'kind': ['test'], 'name': 'a_new_test_file', 'test': True}
        for chosen in (['all'], ['rest', 'module'], ['rest', 'module-unit', 'module-integration']):
            grown = copy.deepcopy(self.packages) + [
                package('a-new-package', ('lib', 'a_new_package'), ('test', 'its_test'))]
            for existing in grown[:-1]:
                existing['targets'].append(dict(new_file))
            with self.subTest(parts=chosen):
                self.assertEqual(problems(chosen, grown), [])

    def test_a_gap_and_a_double_run_are_both_found(self):
        self.assertIn('credentials-module: test cli_admin runs in 0 jobs',
                      problems(['rest', 'module-unit'], self.packages))
        # An example can hold tests although `cargo metadata` says otherwise.
        self.assertIn('credentials-module: example vault_read_probe runs in 0 jobs',
                      problems(['rest', 'module-integration'], self.packages))
        self.assertIn('credentials-module: bin ck-auth runs in 2 jobs',
                      problems(['rest', 'module', 'module-unit'], self.packages))
        # A kind of target that no group knows is refused rather than guessed.
        odd = copy.deepcopy(self.packages)
        next(p for p in odd if p['name'] == 'credentials-module')['targets'].append(
            {'kind': ['bench'], 'name': 'speed', 'test': True})
        self.assertEqual(problems(['rest', 'module-unit', 'module-integration'], odd),
                         ['credentials-module: bench speed runs in 0 jobs'])

    def test_steps_after_the_tests_build_the_packages_of_their_job(self):
        # Another selection turns on other features and compiles shared crates again.
        for path, name in ((CI, 'test'), (RELEASE, 'assets')):
            for step in job(path, name)['steps']:
                run = step.get('run', '')
                if 'cargo test' not in run or step['name'] == 'Client without transport':
                    continue
                with self.subTest(job=name, step=step['name']):
                    self.assertRegex(run, r'cargo test --locked (\$PACKAGES|--workspace) ')
                    if '$PACKAGES' in run:
                        self.assertIn('PACKAGES=$(python3 scripts/test-parts.py packages "$TEST_PART")', run)
                    else:
                        self.assertIn("runner.os == 'Linux'", step['if'], 'only the Linux jobs build the whole workspace')

    def test_a_named_package_that_left_the_workspace_is_refused(self):
        for name in parts.MODULE:
            renamed = [p for p in self.packages if p['name'] != name]
            for part in ('rest', 'module', 'module-unit', 'module-integration'):
                with self.subTest(package=name, part=part), self.assertRaisesRegex(SystemExit, name):
                    parts.cargo_arguments(part, renamed)

    def test_the_parts_of_the_module_build_no_tests_of_other_packages(self):
        # The core's own tests take minutes to build and run in `rest`.
        for part in ('module', 'module-unit', 'module-integration'):
            self.assertLessEqual({package for package, _, _ in parts.targets(part, self.packages)}, set(parts.MODULE))
        self.assertLessEqual({('claustrum-daemon', 'lib', 'claustrum_daemon'), ('claustrum-cli', 'lib', 'claustrum_cli'),
                              ('claustrum-outbound', 'lib', 'claustrum_outbound')},
                             parts.targets('module-unit', self.packages))
        self.assertEqual({kind for _, kind, _ in parts.targets('module-integration', self.packages)}, {'test'})

    def test_the_parts_give_cargo_these_arguments(self):
        module = '-p credentials-module -p claustrum-daemon -p claustrum-cli -p claustrum-outbound'
        for part, expected in {
            'all': '--workspace --lib --bins --examples --test *',
            'rest': '--workspace --exclude claustrum-cli --exclude claustrum-daemon --exclude claustrum-outbound '
                    '--exclude credentials-module --features credentials-core/test-support --lib --bins --examples --test *',
            'module': f'{module} --lib --bins --examples --test *',
            'module-unit': f'{module} --lib --bins --examples',
            'module-integration': f'{module} --test *',
        }.items():
            self.assertEqual(' '.join(parts.cargo_arguments(part, self.packages)), expected)
        with self.assertRaisesRegex(SystemExit, 'usage'):
            parts.main(['run', 'modul'])

    def test_features_of_the_packages_left_out_follow_into_the_rest(self):
        # Without the feature, the core's tests behind it compile to nothing and pass.
        needs = [{'name': 'base', 'features': ['test-support', 'slow'], 'optional': False},
                 {'name': 'base', 'features': ['never'], 'optional': True},
                 {'name': 'serde', 'features': ['derive'], 'optional': False}]
        packages = [package('base', ('lib', 'base')),
                    package('credentials-module', ('lib', 'm'), dependencies=needs)]
        self.assertEqual(parts.features_for_rest(packages), ['base/slow', 'base/test-support'])
        # A feature can also come through one of another package that is left out, or through
        # a default feature. One that nothing turns on stays off.
        packages[1]['dependencies'] = [{'name': 'claustrum-daemon', 'features': ['seams'], 'optional': False}]
        daemon = package('claustrum-daemon', ('lib', 'd'))
        daemon['features'] = {'default': ['base/quick'], 'seams': ['inner', 'dep:serde'], 'inner': ['base?/deep'],
                              'unused': ['base/never']}
        self.assertEqual(parts.features_for_rest([*packages, daemon]), ['base/deep', 'base/quick'])

    def test_targets_that_need_a_feature_are_named_by_a_step(self):
        steps = job(CI, 'test')['steps']
        commands = [step['run'] for step in steps if 'cargo test' in step.get('run', '')]
        for item in self.packages:
            for target in item['targets']:
                if 'required-features' in target:
                    self.assertIn(target['name'], FEATURE_PROGRAMS, 'name the test that starts it')
        for source in sorted(ROOT.glob('crates/*/tests/*.rs')):
            attribute = re.search(r'^#!\[cfg\((.*?)\)\]$', source.read_text(encoding='utf-8'), re.M | re.S)
            features = set(re.findall(r'feature = "([^"]+)"', attribute[1])) if attribute else set()
            # `test-support` is on in every part.
            for feature in features - {'test-support'}:
                with self.subTest(test=source.stem, feature=feature):
                    self.assertTrue(any(re.search(rf'--test {source.stem}\b', command) and feature in command
                                        for command in commands),
                                    'without its feature this file runs zero tests and passes')

    def test_every_target_named_by_a_step_has_a_reason(self):
        text = ''.join((ROOT / path).read_text(encoding='utf-8') for path in (
            CI, RELEASE, 'scripts/windows-ci.sh', 'scripts/test-native-store.sh'))
        self.assertEqual(set(re.findall(r'--test ([a-z_0-9]+)', text)), set(ALSO_NAMED))
        self.assertLessEqual(set(FEATURE_PROGRAMS.values()), set(ALSO_NAMED))

    def test_every_job_has_work_and_every_platform_runs_the_checks_once(self):
        for path, name in ((CI, 'test'), (RELEASE, 'assets')):
            described = job(path, name)
            # Only a rehearsal builds and tests; a release publishes the packages of a rehearsal.
            # On master the tests are skipped when the train has just run them; see green-run.py.
            self.assertEqual(described.get('if'), "${{ !cancelled() && needs.takeover.outputs.run == '' }}"
                             if path == CI else 'inputs.rehearse')
            self.assertNotIn('continue-on-error', described)
            entries = entries_of(path, name)
            for entry in entries:
                self.assertTrue(entry.get('tests') or entry.get('checks'), entry)
            for platform in {entry['os'] for entry in entries}:
                self.assertEqual(sum(entry.get('checks') == 'true' for entry in entries
                                     if entry['os'] == platform), 1, platform)
            self.assertLessEqual(sum(entry['os'] == 'macos' for entry in entries), 2,
                                 'the organization shares a small number of Macs')
            step = next(step for step in described['steps'] if step.get('name') == 'Test')
            self.assertEqual(step['env'], {'TEST_PART': '${{ matrix.tests }}', 'TEST_MINUTES': '${{ matrix.minutes }}'})
            self.assertTrue(step['run'].endswith(' python3 scripts/test-parts.py run "$TEST_PART"'))
            self.assertNotIn('continue-on-error', step)
            self.assertIn(step.get('if'), ("matrix.tests", "matrix.tests && runner.os != 'Windows'"))
            # A hang ends at about twice the usual time, and the log names the test. The script
            # gets the same limit as the step, so that it can stop and report shortly before
            # GitHub ends the step. Started with `exec`, it also hears of a cancelled run.
            for step in described['steps']:
                run = step.get('run', '')
                if not re.search(r'cargo test|test-parts|test-native-store|windows-ci', run):
                    continue
                with self.subTest(job=name, step=step['name']):
                    limit = re.search(r'^(?:CK_\S+ \\\n)?exec bash scripts/ci-test-step\.sh (\S+) ', run, re.M)
                    self.assertIsNotNone(limit)
                    if limit[1] == '"$TEST_MINUTES"':
                        self.assertEqual(step['timeout-minutes'], '${{ matrix.minutes }}')
                    else:
                        self.assertEqual(step['timeout-minutes'], limit[1])
            for entry in entries:
                self.assertEqual('minutes' in entry, 'tests' in entry or entry['os'] == 'windows', entry)
                self.assertLessEqual(int(entry.get('minutes', 0)), 60)


if __name__ == '__main__':
    unittest.main()
