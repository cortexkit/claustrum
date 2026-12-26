#!/usr/bin/env python3
"""Run one part of the workspace's tests, so that GitHub can spread them over several jobs.

    test-parts.py run PART [--one-at-a-time]
                                  build the part with `cargo test` and run its programs,
                                  integration programs two at once (see test_programs.py)
    test-parts.py packages PART   print the packages and features it builds, for a step
                                  that runs single tests of them in the same job

The jobs of one platform must together run every package's every target once.
`all` is the whole workspace in one job. Otherwise one job takes `rest`, everything that
no other part names: a new package runs there without anybody listing it. A new test file
of a named package runs in that package's part. scripts/tests/test_test_parts.py checks
the workflows against this file and `cargo metadata`.

`packages` keeps a job to one set of features. Cargo joins the features of all packages it
builds together, so `-p`, `--workspace` and `rest` each compile many shared crates anew.

The examples belong to the parts too: some hold tests. `cargo metadata` calls their
`test` false, and still Cargo runs those tests when a command names the examples.
"""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_programs

# The vault's module: its two programs with the tests that need both, the daemon, the
# command, and what these two share.
MODULE = ('credentials-module', 'claustrum-daemon', 'claustrum-cli', 'claustrum-outbound')

# Parts that name their packages. `unit` is the tests inside the sources and the examples;
# `integration` is the files in the packages' tests folders.
NAMED = {
    'module': (MODULE, ('unit', 'integration')),
    'module-unit': (MODULE, ('unit',)),
    'module-integration': (MODULE, ('integration',)),
}
PARTS = ('all', 'rest', *NAMED)

SELECT = {
    'unit': ['--lib', '--bins', '--examples'],
    'integration': ['--test', '*'],
}
GROUPS = {'test': 'integration', 'bin': 'unit', 'example': 'unit',
          **{kind: 'unit' for kind in ('lib', 'rlib', 'dylib', 'cdylib', 'staticlib', 'proc-macro')}}


def workspace():
    return json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--no-deps', '--locked', '--format-version', '1']))['packages']


def named_packages():
    return sorted({package for packages, _ in NAMED.values() for package in packages})


def features_for_rest(packages):
    """The workspace features that only the packages `rest` leaves out would turn on.

    Cargo joins the features of everything it builds together. The module's tests turn on
    the core's `test-support`, so without the module the core's tests behind that feature
    would compile to nothing and pass as zero tests. A package left out can turn a feature
    on itself or through a feature of another one that is left out too.
    """
    tables = {package['name']: package.get('features', {}) for package in packages}
    left_out = set(named_packages())
    found, seen = set(), set()
    waiting = [(name, 'default') for name in left_out]
    waiting += [(dependency['name'], feature)
                for package in packages if package['name'] in left_out
                for dependency in package['dependencies'] if not dependency['optional']
                for feature in dependency['features']]
    while waiting:
        name, feature = waiting.pop()
        if (name, feature) in seen or name not in tables:
            continue
        seen.add((name, feature))
        if name not in left_out:
            found.add(f'{name}/{feature}')
            continue
        for entry in tables[name].get(feature, []):
            if '/' in entry:
                waiting.append(tuple(entry.replace('?', '').split('/')))
            elif not entry.startswith('dep:'):
                waiting.append((name, entry))
    return sorted(found)


def package_arguments(part, packages):
    if part == 'all':
        return ['--workspace']
    names = {package['name'] for package in packages}
    # Cargo only warns about an unknown `--exclude`, and its package would then run twice.
    missing = [package for package in named_packages() if package not in names]
    if missing:
        sys.exit(f"test-parts.py: not in the workspace: {', '.join(missing)}. "
                 'Correct NAMED in scripts/test-parts.py.')
    if part == 'rest':
        arguments = ['--workspace']
        for package in named_packages():
            arguments += ['--exclude', package]
        features = features_for_rest(packages)
        return arguments + (['--features', ','.join(features)] if features else [])
    return [argument for package in NAMED[part][0] for argument in ('-p', package)]


def cargo_arguments(part, packages):
    groups = NAMED[part][1] if part in NAMED else SELECT
    return package_arguments(part, packages) + [argument for group in groups for argument in SELECT[group]]


def targets(part, packages):
    """The (package, kind, name) of every target the part's arguments select."""
    selected = set()
    for package in packages:
        named = package['name'] in named_packages()
        if part == 'rest' and named or part in NAMED and package['name'] not in NAMED[part][0]:
            continue
        for target in package['targets']:
            kind = target['kind'][0]
            if GROUPS.get(kind) not in (NAMED[part][1] if part in NAMED else SELECT):
                continue
            selected.add((package['name'], kind, target['name']))
    return selected


def main(arguments):
    *arguments, one_at_a_time = arguments if arguments[-1:] == ['--one-at-a-time'] else [*arguments, '']
    if len(arguments) != 2 or arguments[0] not in ('run', 'packages') or arguments[1] not in PARTS:
        sys.exit(f"usage: test-parts.py run PART [--one-at-a-time] | packages PART\nparts: {', '.join(PARTS)}")
    action, part = arguments
    if action == 'packages':
        # Bytes, because Python would end the line with a carriage return on Windows and the
        # shell would hand that to Cargo.
        sys.stdout.buffer.write((' '.join(package_arguments(part, workspace())) + '\n').encode())
        return 0
    # One run names every failing test, not only those in the first failing target.
    command = ['cargo', 'test', '--locked', '--no-fail-fast', *cargo_arguments(part, workspace())]
    print('+', *command, flush=True)
    groups = NAMED[part][1] if part in NAMED else SELECT
    if one_at_a_time or test_programs.AT_ONCE == 1 or 'integration' not in groups:
        return subprocess.run(command).returncode
    return test_programs.run(command)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
