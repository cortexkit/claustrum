#!/usr/bin/env python3
"""Is there a complete green run of the checks for this commit?

GitHub calls a run a success when none of its jobs failed, also when some were skipped. So
its word isn't enough: every job that the workflow file of that very commit describes must
have run and succeeded. A skipped matrix appears as one job under its unfilled name, such as
`Test (${{ matrix.label || matrix.os }})`, and then the real names are missing.

  green-run.py complete RUN WORKFLOW
                                Did every job of this run succeed? WORKFLOW is the file that
                                decides over a landing, such as ci.yml. Exit 0: yes. 1: no,
                                with what is missing. 2: can't tell. 3: the run is one of
                                another workflow, where a skipped job can be normal.
  green-run.py require COMMIT   Refuse unless a push to master or a train/ branch of this
                                repository has such a run of ci.yml. With --running-is-enough
                                a run that hasn't ended is accepted too.
  green-run.py takeover BEFORE COMMIT
                                For the first job of a run on master: write the id of the
                                train's green run to GITHUB_OUTPUT, so that the other jobs can
                                be skipped. Whatever is unclear writes nothing, and then
                                everything runs. This never fails.

The repository is GITHUB_REPOSITORY, and `gh` needs a token that may read Actions.
OPERATOR_GH can name another `gh`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

CI = '.github/workflows/ci.yml'
# The job that calls `takeover`. It says nothing about the tests, so its result doesn't count.
LOOKUP_JOB = 'takeover'
# A push that touches one of these runs everything on master: only its runs fill the caches,
# and what a cache holds depends on them. ci.yml names the compiler and the caches' keys.
ALWAYS_RUN = re.compile(r'(^|/)(Cargo\.lock|Cargo\.toml|rust-toolchain(\.toml)?|\.cargo/.*)$|^' + re.escape(CI) + '$')


def git(*arguments: str) -> str:
    return subprocess.run(['git', *arguments], check=True, stdout=subprocess.PIPE, text=True, encoding='utf-8').stdout


def gh(*arguments: str) -> str:
    command = [os.environ.get('OPERATOR_GH') or 'gh', 'api', *arguments]
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True, encoding='utf-8').stdout


def listed(path: str, field: str) -> list[dict]:
    # One JSON object per line, because gh prints the pages of a long reply one after another.
    separator = '&' if '?' in path else '?'
    lines = gh('--paginate', f'{path}{separator}per_page=100', '--jq', f'.{field}[] | tojson').splitlines()
    return [json.loads(line) for line in lines]


def actions() -> str:
    return f"repos/{os.environ['GITHUB_REPOSITORY']}/actions"


def parse(source: str) -> dict:
    location = Path(__file__).resolve().parent / 'lib/workflow-gates.py'
    # Importing the parser writes a bytecode file beside it. In a clean checkout
    # that can make the next train refuse to start after this one fails.
    parse_workflow = runpy.run_path(os.fspath(location))['parse_workflow']
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, 'workflow.yml')
        path.write_text(source, encoding='utf-8')
        return parse_workflow(os.fspath(path))


def filled(name: str, entry: dict) -> str:
    """The name GitHub shows for one job of a matrix."""
    def value(match: re.Match) -> str:
        for term in match[1].split('||'):
            wanted = re.fullmatch(r'\s*matrix\.(\w+)\s*', term)
            if wanted is None:
                raise ValueError(f'the job name {name!r} is made in a way this script does not know')
            if entry.get(wanted[1]):
                return str(entry[wanted[1]])
        return ''
    return re.sub(r'\$\{\{(.*?)\}\}', value, name)


def described_jobs(workflow: dict) -> tuple[list[str], str]:
    """The name of every job that must have run, and the name of the lookup job."""
    names, lookup = [], ''
    for key, job in workflow['jobs'].items():
        name = job.get('name') or key
        if key == LOOKUP_JOB:
            lookup = name
            continue
        matrix = (job.get('strategy') or {}).get('matrix')
        if matrix is None:
            names.append(filled(name, {}))
        elif isinstance(matrix, dict) and set(matrix) == {'include'}:
            names += [filled(name, entry) for entry in matrix['include']]
        else:
            raise ValueError(f'the matrix of the job {key} has a shape this script does not know')
    if not names or len(names) != len(set(names)):
        raise ValueError('the workflow file does not give every job a name of its own')
    return names, lookup


def missing(run: dict) -> list[str]:
    """What this run lacks to be complete and green. Empty when it lacks nothing."""
    if run['status'] != 'completed':
        return ['it has not ended yet']
    lacks = [] if run['conclusion'] == 'success' else [f"it ended with {run['conclusion']}"]
    names, lookup = described_jobs(parse(git('show', f"{run['head_sha']}:{run['path'].split('@')[0]}")))
    jobs = [job for job in listed(f"{actions()}/runs/{run['id']}/jobs", 'jobs') if job['name'] != lookup]
    for name in names:
        found = [job for job in jobs if job['name'] == name]
        if len(found) != 1:
            lacks.append(f'{name} is there {len(found)} times' if found else f'{name} did not run')
        elif (found[0]['status'], found[0]['conclusion']) != ('completed', 'success'):
            lacks.append(f"{name}: {found[0]['conclusion'] or found[0]['status']}")
        elif not any(step['conclusion'] == 'success' for step in found[0].get('steps') or []):
            lacks.append(f'{name} ran no step')
    lacks += [f"{job['name']} is not a job of the workflow file ({job['conclusion'] or job['status']})"
              for job in jobs if job['name'] not in names]
    return lacks


def misplaced(run: dict, branches: tuple[str, ...]) -> str:
    """Why this run doesn't speak for the commit, whatever its result."""
    repository = os.environ['GITHUB_REPOSITORY']
    if run['path'].split('@')[0] != CI:
        return f"it ran {run['path']}"
    if run['event'] != 'push':
        return f"it was started by {run['event']}, not by a push"
    if (run.get('head_repository') or {}).get('full_name') != repository:
        return 'it is from another repository'
    branch = run['head_branch'] or ''
    if not any(branch == wanted or wanted.endswith('/') and branch.startswith(wanted) for wanted in branches):
        return f'it ran on {branch}'
    return ''


def look(commit: str, branches: tuple[str, ...]) -> tuple[dict | None, list[tuple[dict, str]]]:
    """The first complete green run of a commit, or every run with what is wrong with it."""
    if re.fullmatch(r'[0-9a-f]{40}', commit) is None:
        raise ValueError(f'{commit!r} is not a full commit id')
    refused = []
    for run in listed(f'{actions()}/workflows/{Path(CI).name}/runs?head_sha={commit}', 'workflow_runs'):
        # The filter is GitHub's; the promise is this script's.
        if run['head_sha'] != commit:
            continue
        reason = misplaced(run, branches) or '; '.join(missing(run))
        if not reason:
            return run, []
        refused.append((run, reason))
    return None, refused


def shown(run: dict) -> str:
    return f"run {run['id']} of {run['head_branch']} ({run['html_url']})"


def complete(run_id: str, workflow: str) -> int:
    if re.fullmatch(r'[1-9][0-9]*', run_id) is None:
        raise ValueError(f'{run_id!r} is not the id of a run')
    run = json.loads(gh(f'{actions()}/runs/{run_id}'))
    if Path(run['path'].split('@')[0]).name != workflow:
        print(f"it is a run of {run['path']}, not of {workflow}")
        return 3
    lacks = missing(run)
    for reason in lacks:
        print(reason)
    return 1 if lacks else 0


def require(commit: str, running_is_enough: bool) -> int:
    run, refused = look(commit, ('master', 'train/'))
    if run:
        print(f'every job of the checks succeeded for this commit: {shown(run)}')
        return 0
    running = [found for found, _ in refused
               if found['status'] != 'completed' and not misplaced(found, ('master', 'train/'))]
    if running and running_is_enough:
        print(f'::warning::The checks of this commit are still running: {shown(running[0])}. '
              'Nothing can be published before they are green.')
        return 0
    print(f'REFUSING: no complete green run of the checks for commit {commit}.', file=sys.stderr)
    for found, reason in refused:
        print(f'  {shown(found)}: {reason}', file=sys.stderr)
    if not refused:
        print('  GitHub knows no run of ci.yml for it at all.', file=sys.stderr)
    print('  Needed is a push to master or a train/ branch whose jobs all ran and succeeded.', file=sys.stderr)
    return 1


def takeover(before: str, commit: str) -> int:
    try:
        # A new branch has no commit before, and after a forced push the list would be wrong.
        git('merge-base', '--is-ancestor', before, commit)
        changed = [path for path in git('diff', '--name-only', '--no-renames', '-z', before, commit).split('\0')
                   if ALWAYS_RUN.search(path)]
        if changed:
            print(f"everything runs: this push changes {', '.join(changed[:5])}")
            return 0
        run, refused = look(commit, ('train/',))
        if run is None:
            reasons = '; '.join(f"{shown(found)}: {reason}" for found, reason in refused
                                if found['head_branch'] != 'master')
            print(f"everything runs: no train has a complete green run of this commit. {reasons}")
            return 0
        text = (f"The tests of this commit ran on `{run['head_branch']}` and every job succeeded: "
                f"[run {run['id']}]({run['html_url']}). They are not repeated here.\n")
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
            summary.write(text)
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            output.write(f"run={run['id']}\n")
        print(text)
    except Exception as error:  # noqa: BLE001 -- any doubt means that everything runs
        print(f'everything runs: {type(error).__name__}: {error}')
    return 0


def main(arguments: list[str]) -> int:
    try:
        if arguments[:1] == ['complete'] and len(arguments) == 3:
            return complete(*arguments[1:])
        if arguments[:1] == ['require'] and len(arguments) in (2, 3) and arguments[2:] in ([], ['--running-is-enough']):
            return require(arguments[1], len(arguments) == 3)
        if arguments[:1] == ['takeover'] and len(arguments) == 3:
            return takeover(*arguments[1:])
    except (subprocess.CalledProcessError, OSError, ValueError, KeyError, TypeError) as error:
        print(f'REFUSING: could not look at the runs: {type(error).__name__}: {error}', file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
