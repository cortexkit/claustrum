#!/usr/bin/env bash
# Refuse a nonmatching Mach-O slice, a program built above the supported macOS floor, or
# one that needs a library from outside macOS.
set -euo pipefail

platform="${1:?usage: $0 <platform> <program>...}"
shift
[[ $# -gt 0 ]] || { echo 'REFUSING: name at least one program' >&2; exit 1; }
case "$platform" in
  darwin-arm64) expected=arm64 ;;
  darwin-x64) expected=x86_64 ;;
  *) echo "REFUSING: not a macOS release target: $platform" >&2; exit 1 ;;
esac

for program in "$@"; do
  actual=$(lipo -archs "$program")
  # Require one slice, not merely a universal program that includes the expected slice.
  if [[ "$actual" != "$expected" ]]; then
    echo "REFUSING: $program has architecture '$actual'; $platform requires exactly '$expected'." >&2
    exit 1
  fi
  build=$(vtool -show-build "$program")
  macos=$(awk '$1 == "platform" { print $2 }' <<< "$build")
  minimum=$(awk '$1 == "minos" { print $2 }' <<< "$build")
  if [[ "$macos" != MACOS || ! "$minimum" =~ ^15\.0(\.0)?$ ]]; then
    echo "REFUSING: $program must target macOS 15.0 (found platform '$macos', minimum '$minimum')." >&2
    exit 1
  fi
  # A library from Homebrew exists on the build Mac but not on the Macs of most people.
  libraries=$(otool -L "$program" | awk 'NR > 1 { print $1 }')
  if foreign=$(grep -Ev '^(/usr/lib|/System/Library)/' <<< "$libraries"); then
    echo "REFUSING: $program needs libraries that macOS doesn't have:" >&2
    echo "$foreign" >&2
    exit 1
  fi
  echo "$program: $actual, macOS $minimum"
done
