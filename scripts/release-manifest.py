#!/usr/bin/env python3
"""Read and validate the release metadata that release assets carry."""

from pathlib import Path
import re
import sys


VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


def read_metadata(path: Path, name: str) -> str:
    """Return the one raw value of `name` in [workspace.metadata.release]."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise ValueError(f"cannot read workspace.metadata.release.{name} from {path}") from error

    in_release_metadata = False
    values = []
    for line in lines:
        statement = line.split("#", 1)[0].strip()
        if statement.startswith("[") and statement.endswith("]"):
            in_release_metadata = statement == "[workspace.metadata.release]"
        elif in_release_metadata:
            key, separator, value = statement.partition("=")
            if separator and key.strip() == name:
                values.append(value.strip())

    if len(values) != 1:
        raise ValueError(f"expected one workspace.metadata.release.{name} in {path}")
    return values[0]


def read_required_core(path: Path) -> str:
    """Return the minimum required subc-core version, refusing malformed values."""
    value = read_metadata(path, "requires_core")
    match = re.fullmatch(r'"([^"]*)"|\'([^\']*)\'', value)
    if match is None:
        raise ValueError("workspace.metadata.release.requires_core must be a quoted X.Y.Z string")
    version = match.group(1) if match.group(1) is not None else match.group(2)

    if VERSION.fullmatch(version) is None:
        raise ValueError("workspace.metadata.release.requires_core must be plain X.Y.Z digits")
    return version


def read_store_format(path: Path) -> int:
    """Return the format number of store.db, which is the newest store migration."""
    value = read_metadata(path, "store_format")
    if re.fullmatch(r"[1-9][0-9]*", value) is None:
        raise ValueError("workspace.metadata.release.store_format must be a positive integer")
    return int(value)


def main() -> int:
    arguments = sys.argv[1:]
    read = read_required_core
    if arguments[:1] == ["--store-format"]:
        read = read_store_format
        arguments = arguments[1:]
    if len(arguments) > 1:
        print(f"usage: {sys.argv[0]} [--store-format] [Cargo.toml]", file=sys.stderr)
        return 2
    cargo_toml = Path(arguments[0]) if arguments else Path("Cargo.toml")
    try:
        print(read(cargo_toml))
    except ValueError as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
