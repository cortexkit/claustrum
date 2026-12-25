#!/usr/bin/env python3
"""Run one part of the workspace's tests, so that GitHub can spread them over several jobs.

    test-parts.py run PART      run the part with `cargo test`
    test-parts.py args PART     print its `cargo test` arguments, one per line

The jobs of one platform must together run every package's every target once.
`all` is the whole workspace in one job. Otherwise one job takes `rest`, everything that
no other part names: a new package runs there without anybody listing it. A new test file
of a named package runs in that package's part. scripts/tests/test_test_parts.py checks
the workflows against this file and `cargo metadata`.
"""
import json
import subprocess
import sys

# Parts that name their packages. `unit` is the tests inside the sources, with the examples
# built beside them; `integration` is the files in the package's tests folder.
NAMED = {
    'module': (('credentials-module',), ('unit', 'integration')),
    'module-unit': (('credentials-module',), ('unit',)),
    'module-integration': (('credentials-module',), ('integration',)),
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
    would compile to nothing and pass as zero tests.
    """
    left_out = set(named_packages())
    remaining = {package['name'] for package in packages} - left_out
    return sorted({f"{dependency['name']}/{feature}"
                   for package in packages if package['name'] in left_out
                   for dependency in package['dependencies']
                   if dependency['name'] in remaining and not dependency['optional']
                   for feature in dependency['features']})


def cargo_arguments(part, packages):
    if part == 'all':
        return ['--workspace', '--all-targets']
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
        return arguments + (['--features', ','.join(features)] if features else []) + ['--all-targets']
    chosen, groups = NAMED[part]
    arguments = [argument for package in chosen for argument in ('-p', package)]
    if set(groups) == set(SELECT):
        return arguments + ['--all-targets']
    return arguments + [argument for group in groups for argument in SELECT[group]]


def targets(part, packages):
    """The (package, kind, name) of every target the part's arguments select."""
    selected = set()
    for package in packages:
        named = package['name'] in named_packages()
        if part == 'rest' and named or part in NAMED and package['name'] not in NAMED[part][0]:
            continue
        for target in package['targets']:
            kind = target['kind'][0]
            if kind == 'custom-build':
                continue
            if part in NAMED and GROUPS.get(kind) not in NAMED[part][1]:
                continue
            selected.add((package['name'], kind, target['name']))
    return selected


def main(arguments):
    if len(arguments) != 2 or arguments[0] not in ('run', 'args') or arguments[1] not in PARTS:
        sys.exit(f"usage: test-parts.py run|args PART\nparts: {', '.join(PARTS)}")
    action, part = arguments
    selection = cargo_arguments(part, workspace())
    if action == 'args':
        print('\n'.join(selection))
        return 0
    # One run names every failing test, not only those in the first failing target.
    command = ['cargo', 'test', '--locked', '--no-fail-fast', *selection]
    print('+', *command, flush=True)
    return subprocess.run(command).returncode


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
