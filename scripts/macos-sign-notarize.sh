#!/usr/bin/env bash
# Sign, package, notarize and verify macOS programs of a release that stay plain
# programs. The vault itself becomes an app, which another release step makes.
# Development builds use scripts/release-build.sh instead; this lane requires Apple
# credentials and never falls back to an ad hoc signature.
set -euo pipefail

verify_signature() {
  local program="$1" binary="$2" signature entitlements team_id
  codesign --verify --strict "$program"
  signature=$(codesign -dvvv "$program" 2>&1)
  if [[ "$(sed -n 's/^Identifier=//p' <<< "$signature")" != "$binary" ]]; then
    echo "REFUSING: $binary is signed under the wrong identifier" >&2
    exit 1
  fi
  case "$signature" in
    *flags=*runtime*) ;;
    *) echo "REFUSING: $binary was signed without the hardened runtime" >&2; exit 1 ;;
  esac
  case "$signature" in
    *"Authority=Developer ID Application:"*) ;;
    *) echo "REFUSING: $binary lacks Developer ID Application authority" >&2; exit 1 ;;
  esac
  team_id=$(sed -n 's/^TeamIdentifier=//p' <<< "$signature")
  if [[ -z "$team_id" || "$team_id" == "not set" || "$team_id" == *$'\n'* ]]; then
    echo "REFUSING: $binary does not carry one Developer ID Team ID" >&2
    exit 1
  fi
  case "$signature" in
    *"Timestamp="*) ;;
    *) echo "REFUSING: $binary lacks a secure signature timestamp" >&2; exit 1 ;;
  esac
  # This vault needs no entitlements: it loads no unsigned libraries and uses no JIT.
  # Capture the output before matching it; an early grep exit can hide a codesign error.
  entitlements=$(codesign -d --entitlements - "$program" 2>/dev/null)
  if [[ "$entitlements" == *'<key>'* ]]; then
    echo "REFUSING: $binary must carry no entitlements" >&2
    exit 1
  fi
}

notarize() {
  local archive="$1" result status submission_id
  # The private key stays in its owner-only file. notarytool receives its path,
  # not the key itself, and --wait makes Accepted an observed result, not a guess.
  if ! result=$(xcrun notarytool submit "$archive" \
    --key "$APP_STORE_CONNECT_API_KEY_PATH" \
    --key-id "$APP_STORE_CONNECT_API_KEY_ID" \
    --issuer "$APP_STORE_CONNECT_API_ISSUER_ID" \
    --wait --output-format json); then
    printf '%s\n' "$result" >&2
    echo "REFUSING: notarytool could not submit $archive" >&2
    exit 1
  fi
  printf '%s\n' "$result"
  if ! status=$(python3 -c 'import json, sys; print(json.load(sys.stdin).get("status", ""))' <<< "$result"); then
    echo "REFUSING: notarytool returned malformed JSON for $archive" >&2
    exit 1
  fi
  if [[ "$status" != Accepted ]]; then
    echo "REFUSING: notarization was not accepted for $archive (status: ${status:-missing})" >&2
    if ! submission_id=$(python3 -c 'import json, sys; print(json.load(sys.stdin).get("id", ""))' <<< "$result"); then
      echo "REFUSING: notarytool's refusal has no readable submission ID" >&2
      exit 1
    fi
    if [[ -z "$submission_id" ]]; then
      echo "REFUSING: notarytool's refusal has no submission ID for its log" >&2
      exit 1
    fi
    echo "Notarization log for submission $submission_id:" >&2
    xcrun notarytool log "$submission_id" \
      --key "$APP_STORE_CONNECT_API_KEY_PATH" \
      --key-id "$APP_STORE_CONNECT_API_KEY_ID" \
      --issuer "$APP_STORE_CONNECT_API_ISSUER_ID" || \
      echo "REFUSING: could not retrieve notarytool log for $submission_id" >&2
    exit 1
  fi
}

verify_notarized_archive() {
  local archive="$1" binary="$2" check_dir program
  check_dir=$(mktemp -d "$RUNNER_TEMP/claustrum-notarization.XXXXXX")
  unzip -q "$archive" -d "$check_dir"
  program="$check_dir/$binary"
  [[ -f "$program" ]] || { echo "REFUSING: $archive does not contain $binary" >&2; exit 1; }
  # Verify the program from the finished ZIP, not the file left in the build tree.
  verify_signature "$program" "$binary"

  # A fresh, never-executed copy receives the same quarantine attribute a browser
  # download would carry. This makes codesign ask Apple's online service.
  # Without it, the `notarized` requirement fails for a notarized bare program too,
  # because this computer has no ticket for it yet.
  xattr -w com.apple.quarantine '0081;00000000;Safari;' "$program"
  codesign --verify --strict --check-notarization --test-requirement="=notarized" "$program" || {
    echo "REFUSING: Apple did not confirm notarization of $binary from $archive" >&2
    exit 1
  }
  rm -rf "$check_dir"
}

if [[ "${1:-}" == --verify-only ]]; then
  [[ $# -eq 3 ]] || { echo "usage: $0 --verify-only <archive> <program>" >&2; exit 1; }
  : "${RUNNER_TEMP:?missing runner temporary directory}"
  verify_notarized_archive "$2" "$3"
  exit 0
fi

source_dir="${1:?usage: $0 <source-dir> <asset-dir> <darwin-target> <notices-file> <program>...}"
asset_dir="${2:?asset directory is required}"
target="${3:?darwin target is required}"
notices_source="${4:?third-party notices file is required}"
shift 4
[[ $# -gt 0 ]] || { echo "REFUSING: name at least one program" >&2; exit 1; }
case "$target" in
  darwin-arm64|darwin-x64) ;;
  *) echo "REFUSING: not a macOS release target: $target" >&2; exit 1 ;;
esac

: "${APP_STORE_CONNECT_API_KEY_PATH:?missing App Store Connect API key file}"
: "${APP_STORE_CONNECT_API_KEY_ID:?missing App Store Connect API key ID}"
: "${APP_STORE_CONNECT_API_ISSUER_ID:?missing App Store Connect API issuer ID}"
: "${RUNNER_TEMP:?missing runner temporary directory}"
[[ -r "$APP_STORE_CONNECT_API_KEY_PATH" ]] || {
  echo "REFUSING: App Store Connect API key file is not readable" >&2
  exit 1
}
[[ -f "$notices_source" ]] || {
  echo "REFUSING: third-party notices file is missing: $notices_source" >&2
  exit 1
}

programs=()
for binary in "$@"; do programs+=("$source_dir/$binary"); done
bash "$(dirname "$0")/check-release-macos.sh" "$target" "${programs[@]}"

# An Apple Development identity can sign but cannot be notarized. Require one
# unambiguous Developer ID Application identity before changing either program.
identity_listing=$(security find-identity -v -p codesigning) || {
  echo "REFUSING: could not inspect the release signing keychain" >&2
  exit 1
}
identity=$(awk -F'"' '$2 ~ /^Developer ID Application:/ { print $2 }' <<< "$identity_listing")
if [[ -z "$identity" || "$identity" == *$'\n'* ]]; then
  echo "REFUSING: release requires exactly one valid Developer ID Application signing identity" >&2
  exit 1
fi

# Pin the identifiers because macOS privacy grants are bound to them. The hardened
# runtime prevents a same-user debugger from reading vault secrets from process memory.
# --timestamp uses Apple's secure timestamp service, so the signature remains valid
# after the certificate expires. There is deliberately no ad hoc fallback.
for binary in "$@"; do
  program="$source_dir/$binary"
  [[ -f "$program" ]] || { echo "REFUSING: release program is missing: $program" >&2; exit 1; }
  codesign --force --options runtime --timestamp --sign "$identity" --identifier "$binary" "$program"
  verify_signature "$program" "$binary"
done

notices=THIRD-PARTY-NOTICES.md
mkdir -p "$asset_dir"
cp "$notices_source" "$asset_dir/$notices"
for binary in "$@"; do
  name="$binary-$target"
  cp "$source_dir/$binary" "$asset_dir/$binary"
  # macOS runners provide zip, as they did for the existing packaging step. Keep
  # the executable and its third-party notices together under their plain names.
  (cd "$asset_dir" && zip -q "$name.zip" "$binary" "$notices" && rm -f "$binary")
  archive="$asset_dir/$name.zip"

  notarize "$archive"
  verify_notarized_archive "$archive" "$binary"

  # A ZIP cannot carry a stapled notarization ticket, so do not alter or staple it.
  # Gatekeeper retrieves the ticket online. Only now checksum the exact notarized
  # bytes; the upload steps consume this same archive and its two-field sidecar.
  if command -v shasum >/dev/null 2>&1; then
    (cd "$asset_dir" && shasum -a 256 "$name.zip" > "$name.zip.sha256")
  else
    (cd "$asset_dir" && sha256sum "$name.zip" > "$name.zip.sha256")
  fi
  (cd "$asset_dir" && if command -v shasum >/dev/null 2>&1; then
       shasum -c "$name.zip.sha256"
     else
       sha256sum -c "$name.zip.sha256"
     fi) || { echo "REFUSING: $name.zip.sha256 does not verify $name.zip" >&2; exit 1; }
  echo "$name.zip  $(awk '{print $1}' "$asset_dir/$name.zip.sha256")"
done
rm "$asset_dir/$notices"
