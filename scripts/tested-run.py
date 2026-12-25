#!/usr/bin/env python3
"""Make a release publish the packages of a tested rehearsal instead of building new ones.

A rehearsal (release.yml, dispatched with rehearse=true) keeps its packages as run
artifacts, and people install and test those. The release job must publish the same bytes.

  tested-run.py pick MANIFEST      print the id of the rehearsal of CHECKED_SHA, after
                                   comparing its release manifest with MANIFEST
  tested-run.py fetch DIRECTORY    download the files of TESTED_RUN, check them, and put
                                   them into DIRECTORY for the upload
  tested-run.py compare DIRECTORY  compare the files downloaded from the draft release
                                   with TESTED_SHA256, which `fetch` handed over
  tested-run.py report             end a trial with the files a release would have uploaded

The workflow passes everything else through the environment: GITHUB_REPOSITORY,
ASSET_MATRIX (the platforms, as prepare defines them), and a token for gh.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

WORKFLOW = ".github/workflows/release.yml"
MANIFEST = "release-manifest.json"


def expected_artifacts(matrix: str) -> dict[str, list[str]]:
    """Map each artifact a release needs to the files it must hold, no more and no fewer."""
    artifacts = {
        "rehearsal-manifest": [MANIFEST],
        "rehearsal-module-page": ["module-claustrum.md", "module-claustrum.md.sha256"],
    }
    platforms = [entry["platform"] for entry in json.loads(matrix)["include"]]
    if not platforms:
        raise ValueError("the release matrix names no platform")
    for platform in platforms:
        artifacts[f"rehearsal-{platform}"] = [
            f"{program}-{platform}.zip{suffix}"
            for program in ("ck-auth", "ck-claustrum") for suffix in ("", ".sha256")]
    return artifacts


def objection(run: dict, artifacts: list[dict], sha: str, needed: dict[str, list[str]]) -> str | None:
    """Say why a release of commit `sha` can't use this run, or None when it can."""
    for field, wanted in (("path", WORKFLOW), ("event", "workflow_dispatch"), ("head_sha", sha),
                          ("status", "completed"), ("conclusion", "success")):
        if run[field] != wanted:
            return f"its {field} is {run[field]}, not {wanted}"
    usable = [artifact["name"] for artifact in artifacts if artifact["expired"] is False]
    # Two artifacts of one name would leave open which of them was tested.
    missing = [name for name in needed if usable.count(name) != 1]
    return f"it doesn't hold exactly one unexpired {', '.join(missing)}" if missing else None


def choose(runs: list[tuple[dict, list[dict]]], sha: str, needed: dict[str, list[str]], named: str) -> int:
    """Return the id of the one usable run. `runs` pairs each run with its artifacts."""
    objections = {run["id"]: objection(run, artifacts, sha, needed) for run, artifacts in runs}
    usable = [run_id for run_id, reason in objections.items() if reason is None]
    if len(usable) == 1:
        return usable[0]
    if usable:
        raise ValueError(
            f"several rehearsals of {sha} qualify: {', '.join(map(str, usable))}. Dispatch this "
            "workflow with the tag and tested_run set to the one whose packages were tested.")
    if named:
        raise ValueError(f"run {named} can't be released: {'; '.join(map(str, objections.values()))}")
    raise ValueError(
        f"commit {sha} has no successful rehearsal that still holds all its packages, so run a "
        "rehearsal of that commit first (rehearse=true) and test its packages.")


def gh(*arguments: str) -> str:
    return subprocess.run(["gh", *arguments], check=True, stdout=subprocess.PIPE, text=True).stdout


def api_list(path: str, field: str) -> list[dict]:
    # One JSON object per line, because gh prints the pages of a long reply one after another.
    lines = gh("api", "--paginate", f"{path}per_page=100", "--jq", f".{field}[] | tojson").splitlines()
    return [json.loads(line) for line in lines]


def pick(manifest: Path) -> None:
    repository, sha = os.environ["GITHUB_REPOSITORY"], os.environ["CHECKED_SHA"]
    needed = expected_artifacts(os.environ["ASSET_MATRIX"])
    named = os.environ.get("TESTED_RUN", "")
    actions = f"repos/{repository}/actions"
    if named:
        # The id becomes part of an API path.
        if re.fullmatch(r"[1-9][0-9]*", named) is None:
            raise ValueError("tested_run must be the id of a workflow run, the number in its address")
        found = [json.loads(gh("api", f"{actions}/runs/{named}"))]
    else:
        found = api_list(f"{actions}/workflows/{Path(WORKFLOW).name}/runs?event=workflow_dispatch"
                         f"&head_sha={sha}&", "workflow_runs")
    runs = [(run, api_list(f"{actions}/runs/{run['id']}/artifacts?", "artifacts")) for run in found]
    run_id = choose(runs, sha, needed, named)

    with tempfile.TemporaryDirectory() as directory:
        gh("run", "download", str(run_id), "--repo", repository, "--name", "rehearsal-manifest", "--dir", directory)
        tested = json.loads((Path(directory) / MANIFEST).read_text(encoding="utf-8"))
    if tested != json.loads(manifest.read_text(encoding="utf-8")):
        raise ValueError(f"the {MANIFEST} of run {run_id} says something else than this commit")
    print(run_id)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def same_names(found: set[str], wanted: set[str]) -> None:
    if wanted - found:
        raise ValueError(f"missing {', '.join(sorted(wanted - found))}")
    if found - wanted:
        raise ValueError(f"unexpected {', '.join(sorted(found - wanted))}")


def files_below(directory: Path) -> set[str]:
    return {path.relative_to(directory).as_posix() for path in directory.rglob("*")
            if path.is_symlink() or not path.is_dir()}


def check_download(directory: Path, needed: dict[str, list[str]]) -> dict[str, str]:
    """Check the downloaded artifacts, one folder each, and return every file's sha256."""
    same_names(files_below(directory), {f"{artifact}/{name}" for artifact, names in needed.items() for name in names})
    digests = {name: sha256(directory / artifact / name) for artifact, names in needed.items() for name in names}
    for artifact, names in needed.items():
        for sidecar in (name for name in names if name.endswith(".sha256")):
            name = sidecar[:-len(".sha256")]
            # Windows runners may write " *" before the name and a CR after it.
            line = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]" + re.escape(name) + r"\r?\n?",
                                (directory / artifact / sidecar).read_bytes().decode("utf-8", "replace"))
            if line is None:
                raise ValueError(f"{sidecar} must describe {name}")
            if line.group(1).lower() != digests[name]:
                raise ValueError(f"{name} doesn't match its checksum file")
    return digests


def summarize(title: str, digests: dict[str, str]) -> None:
    rows = "".join(f"| `{name}` | `{digest}` |\n" for name, digest in sorted(digests.items()))
    summary = f"### {title}\n\n| File | SHA-256 |\n| --- | --- |\n{rows}"
    print(summary)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
        output.write(summary)


def fetch(upload: Path) -> None:
    run_id = os.environ["TESTED_RUN"]
    needed = expected_artifacts(os.environ["ASSET_MATRIX"])
    upload.mkdir()
    with tempfile.TemporaryDirectory() as temporary:
        # With several names, gh gives each artifact its own folder.
        names = [argument for name in needed for argument in ("--name", name)]
        gh("run", "download", run_id, "--repo", os.environ["GITHUB_REPOSITORY"], "--dir", temporary, *names)
        digests = check_download(Path(temporary), needed)
        for artifact, files in needed.items():
            for name in files:
                shutil.copyfile(Path(temporary) / artifact / name, upload / name)
    summarize(f"Packages of tested run {run_id}", digests)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"sha256={json.dumps(digests)}\n")


def compare(directory: Path) -> None:
    tested = json.loads(os.environ["TESTED_SHA256"])
    needed = expected_artifacts(os.environ["ASSET_MATRIX"])
    # An empty or partial list of checksums must not make the comparison pass.
    same_names(set(tested), {name for names in needed.values() for name in names})
    same_names(files_below(directory), set(tested))
    changed = [name for name, digest in sorted(tested.items()) if sha256(directory / name) != digest]
    if changed:
        raise ValueError(f"the draft release holds other bytes than the tested run for {', '.join(changed)}")
    print(f"all {len(tested)} files of the draft release are the tested ones")


def report() -> None:
    summarize("Trial: nothing was created, uploaded or published. A release would have uploaded "
              f"these files of tested run {os.environ['TESTED_RUN']}", json.loads(os.environ["TESTED_SHA256"]))


def main() -> int:
    arguments = sys.argv[1:]
    commands = {"pick": pick, "fetch": fetch, "compare": compare}
    if arguments != ["report"] and (len(arguments) != 2 or arguments[0] not in commands):
        print(f"usage: {sys.argv[0]} pick MANIFEST | fetch DIRECTORY | compare DIRECTORY | report", file=sys.stderr)
        return 2
    try:
        if arguments == ["report"]:
            report()
        else:
            commands[arguments[0]](Path(arguments[1]))
    except subprocess.CalledProcessError as error:
        print(f"REFUSING: gh {' '.join(error.cmd[1:3])} failed; see its message above", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
