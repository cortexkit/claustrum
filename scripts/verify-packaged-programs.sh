#!/usr/bin/env bash
# Start the programs from the ZIPs people receive and check their build identity.
set -euo pipefail

asset_dir="${1:?asset directory is required}"
source scripts/lib/ckdev-binary.sh
extract() {
  if command -v unzip >/dev/null 2>&1; then
    unzip -qo "$1"
  elif command -v 7z >/dev/null 2>&1; then
    7z x -y -bso0 -bsp0 "$1" >/dev/null
  elif command -v powershell >/dev/null 2>&1; then
    powershell -NoProfile -NonInteractive -Command \
      "Expand-Archive -Path '$1' -DestinationPath . -Force"
  else
    echo "REFUSING: no extractor on this runner (tried unzip, 7z, powershell)" >&2
    exit 1
  fi
}
ext=""; [ "$RUNNER_OS" = "Windows" ] && ext=".exe"
# Bash 3.2 can report success after an unset-variable error; require explicit completion.
finished=0
t=$(mktemp -d)
cleanup() {
  status=$?
  if [ "$status" -eq 0 ] && [ "${finished:-0}" -ne 1 ]; then
    echo "verify-packaged-programs.sh: exited before successful completion" >&2
    status=1
  fi
  rm -rf "$t"
  exit "$status"
}
trap cleanup EXIT
cp "$asset_dir"/*.zip "$t/"
(cd "$t" && for z in *.zip; do extract "$z"; done)
if [[ "$RUNNER_OS" == macOS ]]; then
  bash scripts/check-release-macos.sh "$PLATFORM" \
    "$t/Credential Vault.app/Contents/MacOS/ck-claustrum" "$t/ck-auth"
fi
# Read the committed bytes, without any checkout line-ending conversion.
git cat-file blob "$BUILT_REV:causes-claustrum.json" > "$t/expected-causes.json"
if [[ "$RUNNER_OS" == Windows ]]; then
  if ! command -v dumpbin.exe >/dev/null; then
    vswhere='/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe'
    tool=$("$vswhere" -latest -products '*' -find 'VC\Tools\MSVC\*\bin\Host*\*\dumpbin.exe' | tr -d '\r' | sort -r | sed -n '1p')
    test -n "$tool"
    export PATH="$(dirname "$(cygpath -u "$tool")"):$PATH"
  fi
  python3 scripts/check_windows_imports.py "$t"/*.exe
fi

for b in ck-claustrum ck-auth; do
  packaged="$t/$b$ext"
  if [[ "$RUNNER_OS" == macOS ]]; then
    # Keep the daemon inside its signed bundle. Both programs start with their release signature.
    if [[ "$b" == ck-claustrum ]]; then packaged="$t/Credential Vault.app/Contents/MacOS/$b"; fi
    smoke_binary="$packaged"
  else
    smoke_binary="$(ckdev_binary "$packaged" "$t")"
  fi
  v=$("$smoke_binary" --version)
  echo "$b -> $v"
  case "$v" in
    *"unknown"*) echo "REFUSING: $b cannot name its own revision"; exit 1 ;;
  esac
  if [[ "$v" != "$b $CRATE_VERSION "* ]]; then
    echo "REFUSING: $b does not report crate version $CRATE_VERSION"
    exit 1
  fi
  # BUILT_REV must name the checkout that supplied the sources, not the dispatch ref.
  case "$v" in
    *"${BUILT_REV:0:7}"*) ;;
    *) echo "REFUSING: $b reports a revision that is not the checked-out source"
       echo "  reported: $v"
       echo "  built at: $BUILT_REV"
       exit 1 ;;
  esac
  if ! "$smoke_binary" --causes > "$t/reported-causes.json" ||
     ! cmp -s "$t/expected-causes.json" "$t/reported-causes.json"; then
    echo "REFUSING: $b --causes does not emit the committed causes-claustrum.json bytes" >&2
    exit 1
  fi
done
finished=1
