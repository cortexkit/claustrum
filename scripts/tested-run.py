#!/usr/bin/env python3
"""Make a release publish the packages of a tested rehearsal instead of building new ones.

A rehearsal (release.yml, dispatched with rehearse=true) keeps its packages as run
artifacts, and people install and test those. The release job must publish the same bytes.

  tested-run.py pick MANIFEST      print the id of the rehearsal of CHECKED_SHA, after
                                   comparing its release manifest with MANIFEST
  tested-run.py fetch DIRECTORY    download the files of TESTED_RUN, check them, and put
                                   them into DIRECTORY for the upload
  tested-run.py flatten DIRECTORY  verify rehearsal artifact folders and copy the files to ASSET_DIR
  tested-run.py check-assets DIRECTORY
                                   check the flat inventory and its causes file against CHECKED_SHA
  tested-run.py check-platform DIRECTORY
                                   check the ZIPs and sidecars of PLATFORM before using them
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
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

WORKFLOW = ".github/workflows/release.yml"
MANIFEST = "release-manifest.json"
CAUSES = "causes-claustrum.json"
CAUSES_ARTIFACT = "rehearsal-causes"
INTEL_PROOF = "Verify Intel macOS packages and tests"


def platform_files(platform: str) -> list[str]:
    return [f"{program}-{platform}.zip{suffix}"
            for program in ("ck-auth", "ck-claustrum") for suffix in ("", ".sha256")]


def expected_artifacts(matrix: str) -> dict[str, list[str]]:
    """Map each artifact a release needs to the files it must hold, no more and no fewer."""
    artifacts = {
        "rehearsal-manifest": [MANIFEST],
        CAUSES_ARTIFACT: [CAUSES, f"{CAUSES}.sha256"],
        "rehearsal-module-page": ["module-claustrum.md", "module-claustrum.md.sha256"],
    }
    platforms = [entry["platform"] for entry in json.loads(matrix)["include"]]
    if not platforms:
        raise ValueError("the release matrix names no platform")
    for platform in platforms:
        artifacts[f"rehearsal-{platform}"] = platform_files(platform)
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


def intel_proof_objection(actions: str, run: dict) -> str | None:
    # GitHub can call a run successful with skipped jobs. An older attempt's success
    # doesn't prove the packages of a newer attempt, which may have replaced them.
    jobs = api_list(f"{actions}/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?", "jobs")
    proofs = [job["conclusion"] for job in jobs if job["name"] == INTEL_PROOF]
    if proofs != ["success"]:
        return f"its latest attempt doesn't have exactly one successful '{INTEL_PROOF}' job"
    return None


def choose(objections: dict[int, str | None], sha: str, named: str) -> int:
    """Return the id of the one run that met all the release requirements."""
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
    objections = {}
    for run in found:
        artifacts = api_list(f"{actions}/runs/{run['id']}/artifacts?", "artifacts")
        objections[run["id"]] = objection(run, artifacts, sha, needed) or intel_proof_objection(actions, run)
    run_id = choose(objections, sha, named)

    # Check the causes file against its checksum and the commit before touching a draft.
    metadata = {name: needed[name] for name in ("rehearsal-manifest", CAUSES_ARTIFACT)}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        download_artifacts(str(run_id), directory, metadata)
        check_download(directory, metadata)
        tested = json.loads((directory / "rehearsal-manifest" / MANIFEST).read_text(encoding="utf-8"))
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


def check_inventory(directory: Path, names: set[str]) -> None:
    parents = {parent.as_posix() for name in names for parent in PurePosixPath(name).parents
               if parent != PurePosixPath(".")}
    found = set()
    for path in directory.rglob("*"):
        relative = path.relative_to(directory).as_posix()
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"unexpected file type for {relative}")
        if not (path.is_dir() and relative in parents):
            found.add(relative)
        if path.is_dir() and relative in names:
            raise ValueError(f"expected a file for {relative}")
    same_names(found, names)


def check_causes(path: Path) -> None:
    revision = os.environ["CHECKED_SHA"]
    try:
        source = subprocess.check_output(["git", "cat-file", "blob", f"{revision}:{CAUSES}"])
    except subprocess.CalledProcessError as error:
        raise ValueError(f"cannot read {CAUSES} from the checked commit {revision}") from error
    if path.read_bytes() != source:
        raise ValueError(f"{CAUSES} differs from the checked commit {revision}")


def check_sidecar(directory: Path, sidecar: str, digest: str) -> None:
    name = sidecar.removesuffix(".sha256")
    # Windows runners may write " *" before the name and a CR after it.
    line = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]" + re.escape(name) + r"\r?\n?",
                        (directory / sidecar).read_bytes().decode("utf-8", "replace"))
    if line is None:
        raise ValueError(f"{sidecar} must describe {name}")
    if line.group(1).lower() != digest:
        raise ValueError(f"{name} doesn't match its checksum file")


def check_download(directory: Path, needed: dict[str, list[str]]) -> dict[str, str]:
    """Check the downloaded artifacts, one folder each, and return every file's sha256."""
    check_inventory(directory, {f"{artifact}/{name}" for artifact, names in needed.items() for name in names})
    digests = {name: sha256(directory / artifact / name) for artifact, names in needed.items() for name in names}
    for artifact, names in needed.items():
        for sidecar in (name for name in names if name.endswith(".sha256")):
            check_sidecar(directory / artifact, sidecar, digests[sidecar.removesuffix(".sha256")])
    check_causes(directory / CAUSES_ARTIFACT / CAUSES)
    return digests


def summarize(title: str, digests: dict[str, str]) -> None:
    rows = "".join(f"| `{name}` | `{digest}` |\n" for name, digest in sorted(digests.items()))
    summary = f"### {title}\n\n| File | SHA-256 |\n| --- | --- |\n{rows}"
    print(summary)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
        output.write(summary)


def download_artifacts(run_id: str, directory: Path, needed: dict[str, list[str]]) -> None:
    # With several names, gh gives each artifact its own folder.
    names = [argument for name in needed for argument in ("--name", name)]
    gh("run", "download", run_id, "--repo", os.environ["GITHUB_REPOSITORY"], "--dir", str(directory), *names)


def copy_download(directory: Path, output: Path, needed: dict[str, list[str]]) -> dict[str, str]:
    digests = check_download(directory, needed)
    output.mkdir()
    for artifact, files in needed.items():
        for name in files:
            shutil.copyfile(directory / artifact / name, output / name)
    return digests


def fetch(upload: Path) -> None:
    run_id = os.environ["TESTED_RUN"]
    needed = expected_artifacts(os.environ["ASSET_MATRIX"])
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        download_artifacts(run_id, directory, needed)
        digests = copy_download(directory, upload, needed)
    summarize(f"Packages of tested run {run_id}", digests)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"sha256={json.dumps(digests)}\n")


def flatten(directory: Path) -> None:
    copy_download(directory, Path(os.environ["ASSET_DIR"]), expected_artifacts(os.environ["ASSET_MATRIX"]))


def asset_names() -> set[str]:
    return {name for names in expected_artifacts(os.environ["ASSET_MATRIX"]).values() for name in names}


def check_assets(directory: Path) -> None:
    check_inventory(directory, asset_names())
    check_causes(directory / CAUSES)


def check_platform(directory: Path) -> None:
    names = platform_files(os.environ["PLATFORM"])
    check_inventory(directory, set(names))
    for name in (name for name in names if name.endswith(".zip")):
        with zipfile.ZipFile(directory / name) as archive:
            for entry in archive.namelist():
                if PurePosixPath(entry).name in (CAUSES, f"{CAUSES}.sha256"):
                    raise ValueError(f"{name} contains {entry}, which belongs beside the ZIPs")
        check_sidecar(directory, f"{name}.sha256", sha256(directory / name))


def compare(directory: Path) -> None:
    tested = json.loads(os.environ["TESTED_SHA256"])
    # An empty or partial list of checksums must not make the comparison pass.
    same_names(set(tested), asset_names())
    check_inventory(directory, set(tested))
    changed = [name for name, digest in sorted(tested.items()) if sha256(directory / name) != digest]
    if changed:
        raise ValueError(f"the draft release holds other bytes than the tested run for {', '.join(changed)}")
    print(f"all {len(tested)} files of the draft release are the tested ones")


def report() -> None:
    summarize("Trial: nothing was created, uploaded or published. A release would have uploaded "
              f"these files of tested run {os.environ['TESTED_RUN']}", json.loads(os.environ["TESTED_SHA256"]))


def main() -> int:
    arguments = sys.argv[1:]
    commands = {"pick": pick, "fetch": fetch, "flatten": flatten, "check-assets": check_assets,
                "check-platform": check_platform, "compare": compare}
    if arguments != ["report"] and (len(arguments) != 2 or arguments[0] not in commands):
        directory_commands = " | ".join(f"{name} DIRECTORY" for name in commands if name != "pick")
        print(f"usage: {sys.argv[0]} pick MANIFEST | {directory_commands} | report", file=sys.stderr)
        return 2
    try:
        if arguments == ["report"]:
            report()
        else:
            commands[arguments[0]](Path(arguments[1]))
    except subprocess.CalledProcessError as error:
        print(f"REFUSING: gh {' '.join(error.cmd[1:3])} failed; see its message above", file=sys.stderr)
        return 1
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
