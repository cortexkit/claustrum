#!/usr/bin/env bash
# Run a test command for a CI step and, if it is stopped, name the tests that still ran.
#
#   ci-test-step.sh MINUTES COMMAND...
#
# MINUTES is the step's `timeout-minutes`. The command is stopped a little earlier, so that
# the names reach the log before GitHub ends the step. They are printed after a cancelled
# run too: GitHub signals only a step's first process, so the workflow starts this script
# with `exec`.
set -euo pipefail
exec python3 - "$@" <<'PY'
import os, re, shutil, signal, subprocess, sys, threading, time

limit, command = float(sys.argv[1]) * 60, sys.argv[2:]
limit -= min(60, limit / 10)
started = time.monotonic()
# The program whose output is being read, the programs that run, and the slow tests in them.
program, programs, running, partial, stopped = '', {}, {}, '', []
lock = threading.Lock()
DONE = r'(?:ok|FAILED|ignored\b.*)(?: <[\d.]+s>)?$'


def ended(name):
    programs.pop(name, None)
    for key in [key for key in running if key[0] == name]:
        del running[key]


def read(line):
    """Follow one line. The harness names a slow test once, after a minute; with a single
    test thread it prints `test NAME ... ` first and the result on the same line later."""
    global program
    line = re.sub(r'\x1b\[[0-9;]*m', '', line).rstrip('\r\n')
    clean = lambda path: re.sub(r'(-[0-9a-f]{16})?(\.exe)?$', '', re.split(r'[/\\]', path)[-1])
    now = time.monotonic()
    # test_programs.py keeps the output of a program back until it ends when two run at once,
    # and the Windows lane always does. Both report in lines of this form meanwhile.
    if line.startswith('  [test progress] '):
        news = line[18:]
        if start := re.match(r'running (\S+)$', news):
            programs.setdefault(clean(start[1]), now)
        elif end := re.match(r'(\S+) ended$', news):
            ended(clean(end[1]))
        elif test := re.match(r'(\S+): (\S+) (running for over|finished)', news):
            key = clean(test[1]), test[2]
            running.pop(key, None) if test[3] == 'finished' else running.setdefault(key, now - 60)
    elif start := re.match(r'\s+Running \S.*\((.*)\)$', line):
        ended(program)
        program = clean(start[1])
        programs.setdefault(program, now)
    elif line.startswith('test result:'):
        ended(program)
    elif slow := re.search(r'test (\S+) has been running for over', line):
        running.setdefault((program, slow[1]), now - 60)
    elif test := re.match(r'test (\S+)(?: - should panic)? \.\.\. (.*)$', line):
        if re.match(DONE, test[2]):
            running.pop((program, test[1]), None)
        else:
            running.setdefault((program, test[1]), now)
    elif re.match(DONE, line) and (mine := [key for key in running if key[0] == program]):
        del running[mine[-1]]


def copy():
    global partial
    while chunk := os.read(process.stdout.fileno(), 65536):
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        with lock:
            *lines, partial = (partial + chunk.decode(errors='replace')).split('\n')
            for line in lines:
                read(line)


def stop_everything():
    if os.name == 'nt':
        subprocess.run(['taskkill', '/T', '/F', '/PID', str(process.pid)], capture_output=True)
        return
    for sent in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sent)
            process.wait(3)
        # macOS says "not permitted" for a group whose last members have ended but aren't gone.
        except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
            pass


for name in ('SIGINT', 'SIGTERM', 'SIGBREAK'):
    if hasattr(signal, name):
        signal.signal(getattr(signal, name), lambda *_: stopped.append('the step was cancelled'))
# A full path, because Windows would find its own `bash` before the one in PATH.
process = subprocess.Popen([shutil.which(command[0]) or command[0], *command[1:]], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=os.name != 'nt')
reader = threading.Thread(target=copy, daemon=True)
reader.start()
while process.poll() is None and not stopped:
    if time.monotonic() - started > limit:
        stopped.append(f'the step reached its limit after {(time.monotonic() - started) / 60:.0f} minutes')
    time.sleep(0.1)
if not stopped:
    # A program that a test left behind can hold the output open, so don't wait for its end.
    reader.join(10)
with lock:
    if partial:
        read(partial)
    if stopped or process.returncode and (running or programs):
        why = stopped[0] if stopped else f'the command ended with {process.returncode}'
        print(f'\n=== {why} ===')
        for (name, test), since in running.items():
            print(f'  STILL RUNNING: {name and name + ": "}{test} (for {(time.monotonic() - since) / 60:.1f} minutes)')
        for name, since in programs.items():
            if name not in {key[0] for key in running}:
                print(f'  STILL RUNNING: {name}, no test in it for a minute (for {(time.monotonic() - since) / 60:.1f} minutes)')
        if stopped and not running and not programs:
            print('  No test program was running, so a build or another command was at work.')
        sys.stdout.flush()
if stopped:
    stop_everything()
os._exit(124 if stopped else process.returncode if process.returncode >= 0 else 128 - process.returncode)
PY
