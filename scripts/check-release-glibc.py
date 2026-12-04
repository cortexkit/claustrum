"""Reject Linux release binaries with glibc requirements newer than 2.28."""

import argparse
import os
import re
import subprocess


GLIBC_LIMIT = (2, 28)


def required_glibc(version_info):
    # Version needs put Name before Flags, including weak needs. Version definitions
    # are exports, not requirements, and put Flags first.
    versions = re.findall(r"^\s*0x[0-9a-f]+:\s+Name: GLIBC_([0-9]+(?:\.[0-9]+)+)\s+Flags:", version_info, re.M)
    return max((tuple(map(int, version.split("."))) for version in versions), default=None)


def check_glibc(binaries):
    limit = ".".join(map(str, GLIBC_LIMIT))
    incompatible = []
    for binary in binaries:
        version_info = subprocess.check_output(
            ["readelf", "--wide", "--version-info", "--", binary],
            env=dict(os.environ, LC_ALL="C"), text=True,
        )
        required = required_glibc(version_info)
        if required is None:
            print(f"{binary}: no GLIBC version requirements")
            continue
        version = ".".join(map(str, required))
        print(f"{binary}: requires GLIBC_{version} (limit GLIBC_{limit})")
        if required > GLIBC_LIMIT:
            incompatible.append(binary)
    if incompatible:
        raise ValueError(f"glibc requirement exceeds GLIBC_{limit}: {', '.join(incompatible)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+")
    args = parser.parse_args()
    try:
        check_glibc(args.binaries)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release glibc check: {error}\n")


if __name__ == "__main__":
    main()
