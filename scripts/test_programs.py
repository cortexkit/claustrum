"""Run the test programs that Cargo built, two integration programs at once.

Cargo runs one test program after another. Most integration programs hold a few tests that
wait for a daemon or a terminal, so the processors stay idle: 57 of them took 445 seconds one
by one and about 245 two at a time, with the same processor time.

Cargo stays in charge of what is built and how each program is started. It gets this file as
its `runner`, the command it starts in place of a test program, and `record` notes the
command, folder and environment instead of running it. `run_programs` then starts them.

A program that shares the machine is printed whole when it ends. The `[test progress]`
lines tell meanwhile what each one does, and ci-test-step.sh names a hung test from them.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading

# How many integration programs run at once. With 1, `cargo test` runs them as always.
AT_ONCE = 2

# Integration programs that no other program may run beside, each with its reason: a fixed
# port, the login keychain, a build with Cargo, or a limit on how long something takes.
# A wait that only ends a hang is no reason, if it is long enough for a busy machine. The
# tests that build with Cargo or use the key store need no entry: they are `#[ignore]`d here
# and run in CI steps of their own.
RUNS_ALONE = {
    'browser_oauth_login': 'it takes port 1456, the one callback address that DigitalOcean knows',
}

# A process that a program left behind can hold its output open. Don't wait longer for it.
SECONDS_FOR_THE_REST = 10

PROGRESS = '  [test progress] '
COLOR = re.compile(rb'\x1b\[[0-9;]*m')
output_lock = threading.Lock()


@dataclass
class Program:
    name: str
    header: bytes
    command: list
    folder: str
    environment: dict
    integration: bool
    failed_tests: list = field(default_factory=list)
    problem: str = ''


def say(data):
    with output_lock:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def progress(text):
    say(f'{PROGRESS}{text}\n'.encode())


def record(folder, *command):
    """Cargo calls this in place of a test program."""
    number = len(os.listdir(folder))
    note = {'command': command, 'folder': os.getcwd(), 'environment': dict(os.environ)}
    Path(folder, f'{number:04}.json').write_text(json.dumps(note), encoding='utf-8')
    return 0


def program_name(path):
    return re.sub(r'(-[0-9a-f]{16})?(\.exe)?$', '', re.split(r'[/\\]', path)[-1])


def collect(command):
    """Let Cargo build everything, and return its status and the programs it would run."""
    version = subprocess.check_output(['rustc', '-vV'], text=True)
    host = re.search(r'^host: (\S+)$', version, re.M)[1]
    with tempfile.TemporaryDirectory() as folder:
        runner = json.dumps([sys.executable, os.path.abspath(__file__), folder])
        cargo = subprocess.Popen([*command, '--config', f'target.{host}.runner={runner}'],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        headers = []
        for line in cargo.stdout:
            # Cargo announces each program here. The line is printed when the program runs.
            if re.match(rb'\s+Running .*\(.*\)$', COLOR.sub(b'', line.rstrip())):
                headers.append(line)
            else:
                say(line)
        if cargo.wait():
            return cargo.returncode, []
        notes = [json.loads(path.read_text(encoding='utf-8')) for path in sorted(Path(folder).iterdir())]
    if not notes or len(notes) != len(headers):
        say(f'error: Cargo announced {len(headers)} test programs and started {len(notes)}\n'.encode())
        return 101, []
    return 0, [Program(name=program_name(note['command'][0]), header=header, command=note['command'],
                       folder=note['folder'], environment=note['environment'],
                       integration=b'Running unittests ' not in COLOR.sub(b'', header))
               for note, header in zip(notes, headers)]


def run_program(program, alone):
    """Run one program and note what went wrong. Its output is live only when it is alone."""
    kept, rest, slow = [], b'', set()
    progress(f'running {program.name}')
    if alone:
        say(program.header)
    try:
        process = subprocess.Popen(program.command, cwd=program.folder, env=program.environment,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as error:
        program.problem = f'could not start: {error}'
        say((b'' if alone else program.header) + f'{program.name} {program.problem}\n'.encode())
        progress(f'{program.name} ended')
        return

    def follow():
        nonlocal rest
        while chunk := os.read(process.stdout.fileno(), 65536):
            say(chunk) if alone else kept.append(chunk)
            *lines, rest = (rest + chunk).split(b'\n')
            for line in lines:
                line = COLOR.sub(b'', line).decode(errors='replace').rstrip('\r')
                if test := re.match(r'test (\S+)(?: - should panic)? \.\.\. (ok|FAILED)', line):
                    if test[2] == 'FAILED':
                        program.failed_tests.append(test[1])
                    if test[1] in slow:
                        progress(f'{program.name}: {test[1]} finished')
                elif test := re.search(r'test (\S+) has been running for over (\d+) seconds$', line):
                    slow.add(test[1])
                    progress(f'{program.name}: {test[1]} running for over {test[2]} seconds')

    reader = threading.Thread(target=follow, daemon=True)
    reader.start()
    status = process.wait()
    reader.join(SECONDS_FOR_THE_REST)
    if status < 0:
        name = signal.Signals(-status).name if -status in set(signal.Signals) else 'unknown'
        program.problem = f'was killed by signal {-status} ({name})'
    elif status:
        program.problem = f'ended with {status}' + (f' ({status:#x})' if status > 255 else '')
    if not alone:
        output = b''.join(kept)
        say(program.header + output + (b'' if not output or output.endswith(b'\n') else b'\n'))
    progress(f'{program.name} ended')


def run_programs(programs, at_once=None):
    """Run all programs, whatever happens to one of them, and return Cargo's kind of status."""
    # Unit tests keep all processors busy by themselves.
    alone = [program for program in programs if not program.integration]
    alone += [program for program in programs if program.integration and program.name in RUNS_ALONE]
    for program in alone:
        run_program(program, alone=True)
    together = [program for program in programs if program not in alone]
    with ThreadPoolExecutor(at_once or AT_ONCE) as pool:
        # Reading the results raises what went wrong in a thread.
        list(pool.map(lambda program: run_program(program, alone=False), together))
    failed = [program for program in programs if program.problem]
    if not failed:
        return 0
    say(f'\nerror: {len(failed)} of {len(programs)} test programs failed:\n'.encode())
    for program in failed:
        say(f'    {program.name} {program.problem}\n'.encode())
        for test in program.failed_tests:
            say(f'        {test}\n'.encode())
    return 101


def run(command):
    status, programs = collect(command)
    return status or run_programs(programs)


if __name__ == '__main__':
    sys.exit(record(*sys.argv[1:]))
