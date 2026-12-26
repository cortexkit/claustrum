"""Only a run in which every job of the checks succeeded counts as green."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_script_contracts as contracts

ROOT = contracts.ROOT
CI = '.github/workflows/ci.yml'
REPOSITORY = 'scratch/repo'
# What GitHub lists for a matrix that was skipped: one job, under the name as it is written.
UNFILLED = 'Test (${{ matrix.label || matrix.os }})'
LOOKUP = "Look for the train's run"

# Answers from state.json. The filters in an address are ignored on purpose: the script must
# check every run that it is given. `gh run view` and `gh run list` are for watch-ci.sh.
STUB_GH = '''#!/usr/bin/env python3
import json, os, sys
with open(os.environ["STUB_STATE"]) as file: state = json.load(file)
args = sys.argv[1:]
if state.get("broken"): sys.exit("HTTP 503")
if args[0] == "api":
    path = next(argument for argument in args[1:] if argument.startswith("repos/"))
    if "/jobs" in path:
        for job in state["jobs"][path.split("/runs/")[1].split("/")[0]]: print(json.dumps(job))
    elif "/runs?" in path:
        for run in state["runs"]: print(json.dumps(run))
    else:
        print(json.dumps(next(run for run in state["runs"] if str(run["id"]) == path.rsplit("/", 1)[1])))
elif args[:2] == ["run", "list"]:
    print(state["runs"][0]["id"])
elif args[:2] == ["run", "view"] and "status,conclusion,jobs" in args:
    run = next(run for run in state["runs"] if str(run["id"]) == args[2])
    failed = next((job for job in state["jobs"][args[2]] if job["conclusion"] == "failure"), None)
    print(run["status"] + "|" + (run["conclusion"] or "") + "|" + (failed["name"] + "|1" if failed else ""))
elif args[:2] == ["run", "view"]:
    print("https://example.test/" + args[2])
else:
    sys.exit("unexpected gh " + " ".join(args))
'''


class GreenRun(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        (self.root / 'bin').mkdir()
        gh = self.root / 'bin/gh'
        gh.write_text(STUB_GH)
        gh.chmod(0o755)
        self.env = {**os.environ, 'PATH': f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}",
                    'STUB_STATE': os.fspath(self.root / 'state.json'), 'GITHUB_REPOSITORY': REPOSITORY,
                    'GITHUB_OUTPUT': os.fspath(self.root / 'output'), 'GITHUB_STEP_SUMMARY': os.fspath(self.root / 'summary'),
                    'HOME': os.fspath(self.root), 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
                    'GIT_AUTHOR_NAME': 'a', 'GIT_AUTHOR_EMAIL': 'a@example.test',
                    'GIT_COMMITTER_NAME': 'a', 'GIT_COMMITTER_EMAIL': 'a@example.test'}
        for name in ('OPERATOR_GH', 'REPO', 'WATCH_CI_WORKFLOW', 'GIT_DIR', 'GIT_WORK_TREE'):
            self.env.pop(name, None)
        # A repository with the real workflow and scripts, so that the names are the real ones.
        self.repo = self.root / 'repo'
        for name in (CI, 'scripts/green-run.py', 'scripts/watch-ci.sh', 'scripts/train-push.sh',
                     'scripts/lib/workflow-gates.py', 'scripts/lib/operator-gh.sh'):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.repo / name)
        self.git('init', '-q', '-b', 'master')
        self.before = self.commit('README.md', 'first')
        self.sha = self.commit('src.rs', 'second')
        self.script = contracts.module('green-run')
        names, lookup = self.script.described_jobs(self.script.parse((ROOT / CI).read_text(encoding='utf-8')))
        self.assertEqual(lookup, LOOKUP)
        self.assertEqual(len(names), 8)
        self.assertIn('Test (windows-module-cli)', names)
        self.assertIn('Test (macos)', names)
        self.jobs = [self.job(LOOKUP, 'skipped', steps=False), *map(self.job, names)]

    def git(self, *arguments, cwd=None):
        return subprocess.run(['git', *arguments], cwd=cwd or self.repo, env=self.env, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.strip()

    def commit(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        self.git('add', '-A')
        self.git('commit', '-q', '-m', text)
        return self.git('rev-parse', 'HEAD')

    def job(self, name, conclusion='success', steps=True):
        return {'name': name, 'status': 'completed', 'conclusion': conclusion,
                'steps': [{'conclusion': 'success'}] if steps else []}

    def run_of(self, run_id=7, **changes):
        return {'id': run_id, 'path': CI, 'event': 'push', 'head_branch': 'train/next', 'head_sha': self.sha,
                'status': 'completed', 'conclusion': 'success', 'html_url': f'https://example.test/{run_id}',
                'head_repository': {'full_name': REPOSITORY}, **changes}

    def state(self, *runs, broken=False):
        (self.root / 'state.json').write_text(json.dumps({
            'runs': [run for run, _ in runs], 'jobs': {str(run['id']): jobs for run, jobs in runs}, 'broken': broken}))

    def answer(self, *arguments):
        """What the stub answers, without starting it."""
        answer, previous = io.StringIO(), os.getcwd()
        with contextlib.redirect_stdout(answer), patch.object(sys, 'argv', ['gh', 'api', *arguments]), \
                patch.dict(os.environ, self.env):
            try:
                exec(compile(STUB_GH, 'gh', 'exec'), {'__name__': '__main__'})
            except SystemExit as error:
                raise subprocess.CalledProcessError(1, 'gh', str(error)) from error
        self.assertEqual(os.getcwd(), previous)
        return answer.getvalue()

    def ask(self, *arguments):
        """Run the script in this process: starting programs for every case takes minutes on a
        busy Mac. The tests of watch-ci.sh and train-push.sh below start it for real."""
        for name in ('output', 'summary'):
            (self.root / name).write_text('')
        shown, previous = io.StringIO(), os.getcwd()
        os.chdir(self.repo)
        try:
            with patch.dict(os.environ, self.env, clear=True), patch.object(self.script, 'gh', self.answer), \
                    contextlib.redirect_stdout(shown), contextlib.redirect_stderr(shown):
                status = self.script.main(list(arguments))
        finally:
            os.chdir(previous)
        return subprocess.CompletedProcess(arguments, status, shown.getvalue())

    def incomplete(self):
        """Runs that GitHub calls a success, or calls something else, and that aren't green."""
        skipped = [self.job(LOOKUP), self.job(UNFILLED, 'skipped', steps=False)]
        real = self.jobs[1:]
        first = real[0]['name']
        return {
            'a skipped matrix': (skipped, f'{first} did not run'),
            'a skipped matrix of another name': ([self.job('${{ matrix.platform }}', 'skipped', steps=False)], f'{first} did not run'),
            'no job at all': ([], f'{first} did not run'),
            'one missing': (self.jobs[:-1], f"{real[-1]['name']} did not run"),
            'one skipped': ([*self.jobs[:-1], self.job(real[-1]['name'], 'skipped', steps=False)], f"{real[-1]['name']}: skipped"),
            'one failed': ([*self.jobs[:-1], self.job(real[-1]['name'], 'failure')], f"{real[-1]['name']}: failure"),
            'one cancelled': ([*self.jobs[:-1], self.job(real[-1]['name'], 'cancelled')], f"{real[-1]['name']}: cancelled"),
            'one without a step': ([*self.jobs[:-1], self.job(real[-1]['name'], steps=False)], f"{real[-1]['name']} ran no step"),
            'one twice': ([*self.jobs, self.job(first)], f'{first} is there 2 times'),
            'an unknown job': ([*self.jobs, self.job('Something else')], 'Something else is not a job of the workflow file'),
        }

    def test_a_complete_green_run_is_accepted(self):
        for branch in ('train/next', 'master'):
            # The lookup job's own result says nothing: a train skips it, and it may fail.
            for conclusion in ('skipped', 'success', 'failure'):
                with self.subTest(branch=branch, lookup=conclusion):
                    self.state((self.run_of(head_branch=branch), [self.job(LOOKUP, conclusion), *self.jobs[1:]]))
                    result = self.ask('require', self.sha)
                    self.assertEqual(result.returncode, 0, result.stdout)
                    self.assertIn('https://example.test/7', result.stdout)
        self.assertEqual(self.ask('complete', '7', 'ci.yml').returncode, 0)

    def test_an_incomplete_run_is_green_for_nobody(self):
        for case, (jobs, reason) in self.incomplete().items():
            with self.subTest(case=case):
                self.state((self.run_of(), jobs))
                for flag in ([], ['--running-is-enough']):
                    result = self.ask('require', self.sha, *flag)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn('REFUSING', result.stdout)
                    self.assertIn('run 7 of train/next', result.stdout)
                    self.assertIn(reason, result.stdout)
                result = self.ask('complete', '7', 'ci.yml')
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(reason, result.stdout)
                result = self.ask('takeover', self.before, self.sha)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn('everything runs', result.stdout)
                self.assertEqual((self.root / 'output').read_text(), '')

    def test_a_complete_run_counts_beside_an_incomplete_one(self):
        # Master's own run comes first in the list, with its tests skipped.
        self.state((self.run_of(8, head_branch='master'), [self.job(LOOKUP), self.job(UNFILLED, 'skipped', steps=False)]),
                   (self.run_of(7), self.jobs))
        result = self.ask('require', self.sha)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('run 7 of train/next', result.stdout)

    def test_a_run_from_elsewhere_does_not_speak_for_the_commit(self):
        for changes, reason in (({'event': 'pull_request'}, 'pull_request'), ({'event': 'workflow_dispatch'}, 'workflow_dispatch'),
                                ({'event': 'schedule', 'head_branch': 'master'}, 'schedule'),
                                ({'head_repository': {'full_name': 'other/repo'}}, 'another repository'),
                                ({'head_repository': None}, 'another repository'),
                                ({'head_branch': 'trainer/next'}, 'it ran on trainer/next'),
                                ({'head_branch': 'master-2'}, 'it ran on master-2'), ({'head_branch': None}, 'it ran on'),
                                ({'path': '.github/workflows/other.yml'}, 'other.yml'),
                                ({'conclusion': 'failure'}, 'it ended with failure')):
            with self.subTest(**changes):
                self.state((self.run_of(**changes), self.jobs))
                result = self.ask('require', self.sha)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(reason, result.stdout)
                self.ask('takeover', self.before, self.sha)
                self.assertEqual((self.root / 'output').read_text(), '')
        # The filter in the address is GitHub's. A run of another commit is not even named.
        self.state((self.run_of(head_sha=self.before), self.jobs))
        result = self.ask('require', self.sha)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('knows no run', result.stdout)

    def test_a_running_check_is_enough_for_a_rehearsal_only(self):
        self.state((self.run_of(status='in_progress', conclusion=None), self.jobs[:3]))
        result = self.ask('require', self.sha, '--running-is-enough')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('::warning::', result.stdout)
        result = self.ask('require', self.sha)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('has not ended yet', result.stdout)
        self.ask('takeover', self.before, self.sha)
        self.assertEqual((self.root / 'output').read_text(), '')
        # A pull request's run may go on as long as it likes.
        self.state((self.run_of(status='in_progress', conclusion=None, event='pull_request'), []))
        self.assertEqual(self.ask('require', self.sha, '--running-is-enough').returncode, 1)
        step = next(step for step in contracts.module('lib/workflow-gates').parse_workflow(
            os.fspath(ROOT / '.github/workflows/release.yml'))['jobs']['prepare']['steps']
            if step.get('name') == 'Require a complete green run of the checks')
        self.assertNotIn('if', step)
        self.assertEqual(step['env']['WHILE_RUNNING'], "${{ inputs.rehearse && '--running-is-enough' || '' }}")
        for value, status in (('--running-is-enough', 0), ('', 1)):
            self.state((self.run_of(status='in_progress', conclusion=None), []))
            result = subprocess.run(['bash', '-e', '-c', step['run']], cwd=self.repo, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, env=dict(self.env, CHECKED_SHA=self.sha, WHILE_RUNNING=value))
            self.assertEqual(result.returncode, status, result.stdout)

    def test_the_release_asks_before_it_does_anything_else(self):
        jobs = contracts.module('lib/workflow-gates').parse_workflow(
            os.fspath(ROOT / '.github/workflows/release.yml'))['jobs']
        names = [step.get('name') for step in jobs['prepare']['steps']]
        self.assertEqual(names.index('Require a complete green run of the checks'),
                         names.index('Refuse a commit that is not on master') + 1)
        for later in ('Find the tested run', 'Create or update the draft release'):
            self.assertLess(names.index('Require a complete green run of the checks'), names.index(later))
        for name, job in jobs.items():
            self.assertTrue(name == 'prepare' or 'prepare' in job['needs'] or job['needs'] == 'verify', name)

    def test_master_takes_over_the_train_and_links_to_it(self):
        self.state((self.run_of(), self.jobs))
        result = self.ask('takeover', self.before, self.sha)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.root / 'output').read_text(), 'run=7\n')
        self.assertIn('[run 7](https://example.test/7)', (self.root / 'summary').read_text())
        # Master's own earlier run is no train.
        self.state((self.run_of(head_branch='master'), self.jobs))
        self.ask('takeover', self.before, self.sha)
        self.assertEqual((self.root / 'output').read_text(), '')

    def test_master_runs_everything_when_anything_is_unclear(self):
        self.state((self.run_of(), self.jobs))
        for before in ('0' * 40, self.sha[::-1], '', '--help'):
            with self.subTest(before=before):
                result = self.ask('takeover', before, self.sha)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn('everything runs', result.stdout)
                self.assertEqual((self.root / 'output').read_text(), '')
        self.state(broken=True)
        for arguments, status in ((('takeover', self.before, self.sha), 0), (('require', self.sha), 2),
                                  (('require', self.sha, '--running-is-enough'), 2), (('complete', '7', 'ci.yml'), 2)):
            result = self.ask(*arguments)
            self.assertEqual(result.returncode, status, result.stdout)
            self.assertEqual((self.root / 'output').read_text(), '')

    def test_master_always_runs_what_the_caches_depend_on(self):
        for name, always in (('Cargo.lock', True), ('Cargo.toml', True), ('crates/core/Cargo.toml', True), (CI, True),
                             ('rust-toolchain.toml', True), ('.cargo/config.toml', True),
                             ('docs/Cargo.lock.md', False), ('src/lib.rs', False)):
            with self.subTest(changed=name):
                before = self.sha
                text = (self.repo / name).read_text() + '\n# changed\n' if (self.repo / name).exists() else name
                self.commit(name, text)
                # Also when a later commit of the same push doesn't touch the file.
                self.sha = self.commit('later.txt', name)
                self.state((self.run_of(), self.jobs))
                result = self.ask('takeover', before, self.sha)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual((self.root / 'output').read_text(), '' if always else 'run=7\n', result.stdout)
                self.assertEqual(f'this push changes {name}' in result.stdout, always)

    def test_the_workflow_looks_only_on_master_and_runs_everything_without_an_answer(self):
        jobs = contracts.module('lib/workflow-gates').parse_workflow(os.fspath(ROOT / CI))['jobs']
        self.assertEqual(set(jobs), {'takeover', 'test'})
        look = jobs['takeover']
        self.assertEqual(look['permissions'], {'actions': 'read'})
        self.assertEqual(look['continue-on-error'], 'true')
        self.assertEqual(look['if'], "github.event_name == 'push' && !startsWith(github.ref, 'refs/heads/train/')")
        self.assertEqual(look['outputs'], {'run': '${{ steps.look.outputs.run }}'})
        self.assertEqual(look['steps'][0]['with'], {'fetch-depth': '0', 'persist-credentials': 'false'})
        self.assertEqual(look['steps'][1]['id'], 'look')
        self.assertEqual(jobs['test']['needs'], 'takeover')
        self.assertEqual(jobs['test']['if'], "${{ !cancelled() && needs.takeover.outputs.run == '' }}")
        self.assertEqual(jobs['test']['name'], UNFILLED)

    def operator(self, *command):
        env = dict(self.env, OPERATOR_GH=os.fspath(self.root / 'bin/gh'), REPO=REPOSITORY)
        return subprocess.run(['bash', *command], cwd=self.repo, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=contracts.WATCH_HANG_GUARD_SECONDS)

    def test_watching_never_takes_a_skipped_job_for_green(self):
        # The pause between two looks would hold the test up.
        sleep = self.root / 'bin/sleep'
        sleep.write_text('#!/bin/sh\n')
        sleep.chmod(0o755)
        self.state((self.run_of(), self.jobs))
        result = self.operator('scripts/watch-ci.sh', self.sha)
        self.assertEqual(result.returncode, 0, result.stdout)
        for case, (jobs, reason) in self.incomplete().items():
            if case == 'one failed':
                continue
            with self.subTest(case=case):
                self.state((self.run_of(), jobs))
                result = self.operator('scripts/watch-ci.sh', self.sha)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('CI_INCOMPLETE run=7: ', result.stdout)
                self.assertIn(reason, result.stdout)
        # Another workflow skips jobs by design. Watching one by its id works as before.
        self.state((self.run_of(path='.github/workflows/release.yml'), [self.job(UNFILLED, 'skipped')]))
        result = self.operator('scripts/watch-ci.sh', '7')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('skipped jobs are not looked for', result.stdout)

    def test_a_train_lands_only_on_a_complete_green_run(self):
        # Exercise a normal Python installation even if the runner keeps caches elsewhere.
        for key in ('PYTHONDONTWRITEBYTECODE', 'PYTHONPYCACHEPREFIX'):
            self.env.pop(key, None)
        origin = self.root / 'origin.git'
        self.git('clone', '-q', '--bare', os.fspath(self.repo), os.fspath(origin), cwd=self.root)
        self.git('--git-dir', os.fspath(origin), 'update-ref', 'refs/heads/master', self.before)
        self.git('remote', 'add', 'origin', os.fspath(origin))
        self.git('fetch', '-q', 'origin')
        self.git('remote', 'set-head', 'origin', 'master')
        # With this file train-push.sh knows that a push to a train/ branch starts the checks.
        # Without it, it would first push an empty test branch to find out.
        (self.repo / '.git/train-push-proven').write_text('proven')
        landed = lambda: self.git('--git-dir', os.fspath(origin), 'rev-parse', 'refs/heads/master')
        self.state((self.run_of(), [self.job(LOOKUP), self.job(UNFILLED, 'skipped', steps=False)]))
        result = self.operator('scripts/train-push.sh', 'next')
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('not every job ran and succeeded: Test (ubuntu) did not run', result.stdout)
        self.assertEqual(landed(), self.before)
        self.assertEqual(self.git('status', '--porcelain', '-uall'), '')
        self.state((self.run_of(), self.jobs))
        result = self.operator('scripts/train-push.sh', 'next')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(landed(), self.sha)


if __name__ == '__main__':
    unittest.main()
