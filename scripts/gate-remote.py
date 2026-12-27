#!/usr/bin/env python3
"""Run gate workers in writable copies, never mutate the runner's snapshot."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def copy_sources(source, destination):
    shutil.copytree(source, destination, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(*COPY_IGNORED))
    # The CLI tests parse the commands in the latest public release notes. Keep
    # the rest of the agent's working files out of the test checkout.
    notes = Path('.cortexkit/release-notes')
    if (source / notes).is_dir():
        shutil.copytree(source / notes, destination / notes)


def copy_checkout(source, destination, target):
    # Copy the history with the working tree: the worker carries out its own git
    # operations (the floor ratchet compares against a merge target), and cloning
    # alone would silently test HEAD instead of staged/unstaged edits.
    # A local clone validates the source's .git directory, not its worktree root.
    # Snapshot ownership differs from the job user; trust only that exact path,
    # for this command, without widening or changing the user's Git configuration.
    subprocess.run(["git", "-c", "safe.directory=" + str(source / ".git"),
                    "clone", "--quiet", "--no-hardlinks", "--no-checkout",
                    str(source), str(destination)], check=True)
    subprocess.run(["git", "-C", str(destination), "read-tree", "HEAD"], check=True)
    copy_sources(source, destination)
    # Build output goes to a writable cache outside the read-only snapshot, so it
    # survives between runs. A sibling snapshot's own target/ is read-only (and may not
    # exist), so each checkout names its cache directory explicitly.
    target.mkdir(parents=True, exist_ok=True)
    link_target(destination / "target", target)


def copy_windows_snapshot(source, destination, target):
    # Windows snapshots contain staged files, not a Git repository. Preserve
    # those exact files without following a worktree's host-only .git pointer.
    copy_sources(source, destination)
    target.mkdir(parents=True, exist_ok=True)
    link_target(destination / "target", target)


def link_target(link, target):
    if os.name == "nt":
        # Junctions need no symlink privilege. Paths travel as environment data,
        # not shell source, so spaces and command metacharacters remain literal.
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction "
                        "-Path $env:CK_GATE_LINK -Target $env:CK_GATE_TARGET | Out-Null"],
                       env=dict(os.environ, CK_GATE_LINK=str(link), CK_GATE_TARGET=str(target)), check=True)
    else:
        link.symlink_to(target, target_is_directory=True)


def stable_scratch(source):
    """A per-checkout copy location that is the same on every run, emptied first.

    The build cache outlives each run, and copied sources keep their modification
    times, so cargo reuses test binaries built from an earlier copy. Those binaries
    bake in that copy's CARGO_MANIFEST_DIR; with a fresh random directory each run,
    the fixture paths they read pointed at a deleted copy. A path that never changes
    keeps every baked-in path valid. It is keyed on the snapshot path so two
    checkouts never share it, and the runner serialises jobs per checkout.
    """
    key = hashlib.sha256(str(source).encode()).hexdigest()[:16]
    scratch = Path(tempfile.gettempdir()) / f"claustrum-gate-{key}"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    return scratch


def forget_binaries_from_another_copy(checkout, target):
    """Clean the workspace's own build output when the cache was built from a copy elsewhere.

    A stable copy path keeps cached binaries valid from one run to the next, but a
    cache built while the copy lived somewhere else (an older gate, or a moved temp
    directory) still holds binaries pointing at that old location, and cargo won't
    rebuild them because the copied sources keep their old modification times. The
    cache records which copy path built it; on a mismatch, `cargo clean -p` drops
    only the workspace members, so dependencies stay cached.
    """
    marker = target / "gate-copy-path"
    if marker.exists() and marker.read_text() == str(checkout):
        return
    members = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
        cwd=checkout, check=True, stdout=subprocess.PIPE, text=True).stdout
    names = [package["name"] for package in json.loads(members)["packages"]]
    if not names:
        raise RuntimeError("no workspace members found to clean")
    command = ["cargo", "clean"]
    for name in names:
        command += ["-p", name]
    subprocess.run(command, cwd=checkout, check=True)
    marker.write_text(str(checkout))


COPY_IGNORED = {".git", "target", "node_modules", ".cortexkit", "__pycache__"}
# The files that were stamped since the last successful run, beside gate-source-hashes.json.
UNPROVEN_SOURCES = "gate-unproven-sources.json"


def mark_changed_sources(checkout, target):
    """Touch files changed since the last successful run and return pending hashes.

    Cargo decides what to rebuild by comparing source modification times with its
    cached outputs. A build-server snapshot does not carry real mtimes: on Windows
    every file arrives with the same fixed time, older than the cached test binaries,
    so an edited source looked unchanged and the gate ran binaries built from older
    code. Content is the only reliable signal, so the cache keeps a hash per file and
    any file that differs (or is new) is stamped now, which makes cargo rebuild the
    crates that use it and nothing else.

    A run that fails after compiling leaves binaries of its edited sources behind. When the
    edit is then undone, the files match the last successful run again, but the cache
    doesn't. So every file that was stamped since that success is listed beside the hashes
    before anything is built, and is stamped again until a run succeeds. A cache without
    the list may hold such binaries already, so everything is stamped once.
    """
    target.mkdir(parents=True, exist_ok=True)
    manifest = target / "gate-source-hashes.json"
    unproven = target / UNPROVEN_SOURCES
    try:
        previous = json.loads(manifest.read_text())
        stamped = set(json.loads(unproven.read_text()))
    except (FileNotFoundError, ValueError):
        previous, stamped = {}, set()
    current = {}
    now = time.time()
    for root, dirs, files in os.walk(checkout):
        # Prune the build-cache link and other ignored trees before descending.
        dirs[:] = [name for name in dirs if name not in COPY_IGNORED]
        for name in files:
            path = Path(root) / name
            relative = path.relative_to(checkout).as_posix()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            current[relative] = digest
            if relative in stamped or previous.get(relative) != digest:
                stamped.add(relative)
                os.utime(path, (now, now))
    # A file that is gone comes back with its old time, too.
    write_whole(unproven, sorted(stamped | previous.keys() - current.keys()))
    return current


def write_whole(path, value):
    staged = path.with_suffix(".tmp")
    staged.write_text(json.dumps(value, sort_keys=True))
    os.replace(staged, path)


def save_source_hashes(target, current):
    """Commit invalidations only after the command has successfully consumed them."""
    write_whole(target / "gate-source-hashes.json", current)
    # In this order: a run that ends in between only stamps more than it must.
    write_whole(target / UNPROVEN_SOURCES, [])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("full", "fast", "windows"))
    parser.add_argument("--sibling", type=Path)
    parser.add_argument("--plan")
    args = parser.parse_args(argv)
    mode = args.mode
    if mode == "windows":
        os.environ["CK_WINDOWS_GATE_OFFLINE"] = "1"
        os.environ["CARGO_NET_OFFLINE"] = "true"
        # Match the Windows CI test profile. Full debug symbols exhausted the
        # builder's memory compiling the CLI and federation tests together.
        os.environ["CARGO_PROFILE_DEV_DEBUG"] = "line-tables-only"
    sibling = None
    if mode in ("full", "windows"):
        if args.sibling is None:
            parser.error(f"{mode} gate requires --sibling supervisor snapshot path")
        sibling = args.sibling.resolve()
        if not sibling.is_dir():
            print(f"GATE FAILED: supervisor snapshot not found inside runner: {sibling}", file=sys.stderr)
            return 1
    elif args.plan is None:
        parser.error("fast gate requires --plan with the locally resolved scope")
    source = Path.cwd()
    scratch = stable_scratch(source)
    checkout = scratch / "claustrum"
    if mode == "windows":
        copy_windows_snapshot(source, checkout, source / "target")
    else:
        copy_checkout(source, checkout, source / "target")
    forget_binaries_from_another_copy(checkout, source / "target")
    pending_hashes = [(source / "target", mark_changed_sources(checkout, source / "target"))]
    if mode == "full":
        supervisor = scratch / "subconscious"
        # Cached under claustrum's writable target so the supervisor isn't rebuilt
        # from scratch on every gate run.
        copy_checkout(sibling, supervisor, source / "target" / "gate-subconscious")
        target = source / "target" / "gate-subconscious"
        pending_hashes.append((target, mark_changed_sources(supervisor, target)))
        os.environ["CRED_SUBCONSCIOUS_ROOT"] = str(supervisor)
    elif mode == "windows":
        assert sibling is not None
        supervisor = scratch / "subconscious"
        contract = Path("docs/push-sealed-payload.md")
        (supervisor / contract).parent.mkdir(parents=True)
        shutil.copy2(sibling / contract, supervisor / contract)
        # Bash consumes this path; use forward slashes even under native Python.
        os.environ["CRED_SUBCONSCIOUS_ROOT"] = supervisor.as_posix()
    else:
        os.environ["CK_FAST_PLAN"] = args.plan
    os.environ["RUSTC_WRAPPER"] = ""
    os.environ["CARGO_BUILD_RUSTC_WRAPPER"] = ""
    # The tests locate artifacts under each checkout's target directory. A
    # global target override would make the supervisor/picker probe a stale file.
    os.environ.pop("CARGO_TARGET_DIR", None)
    if mode in ("full", "windows"):
        command = ["bash", "scripts/gate.sh", "--lane", "windows-ci" if mode == "windows" else "linux"]
    else:
        command = ["python3", "scripts/fast-check.py", "--linux-worker"]
    result = subprocess.run(command, cwd=checkout)
    if result.returncode == 0:
        for target, hashes in pending_hashes:
            save_source_hashes(target, hashes)
        print("CK_GATE_DONE", flush=True)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
