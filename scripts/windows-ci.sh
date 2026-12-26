#!/usr/bin/env bash
# Shared by the Windows CI job and the full gate's native Windows runner.
# gate.sh supplies run_check/run_expect, so both callers apply the same checks and the
# same minimum test counts.
# Both build-server Windows hosts pre-fetch bun.lock's packages, so offline Windows
# jobs run the Bun steps. Set to 0 to mark them unchecked if that cache goes away.
WINDOWS_MOTOR_HAS_OFFLINE_BUN_CACHE=1

windows_ci() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) ;;
    *) fail "Windows CI lane refuses to run on this host" ;;
  esac
  local shard="${CK_WINDOWS_CI_SHARD-}" offline=0
  # Only GitHub's jobs run two test programs at once; the full gate runs them as always.
  local packages=(--workspace) one_at_a_time=(--one-at-a-time)
  # The full gate's Windows runner stays offline even if it inherits GitHub's environment.
  if [[ "${GITHUB_ACTIONS:-}" != true || "${CK_WINDOWS_GATE_OFFLINE:-}" = 1 ]]; then
    offline=1
  fi
  if [[ -n "${CK_WINDOWS_CI_SHARD+x}" ]]; then
    case "$shard" in
      # `checks` runs no part of the all-targets test; the others are its parts.
      checks|module-unit|module-integration) ;;
      # The commands after the tests build the same packages, so that nothing shared is
      # compiled again with other features.
      rest) read -r -a packages <<< "$(python3 scripts/test-parts.py packages rest)" ;;
      *) fail "Invalid CK_WINDOWS_CI_SHARD: expected checks, rest, module-unit or module-integration" ;;
    esac
    [[ "$offline" = 0 && "${CARGO_NET_OFFLINE:-}" != true ]] ||
      fail "CK_WINDOWS_CI_SHARD requires online GitHub Actions"
    one_at_a_time=()
  fi
  # CI invokes this Bash lane directly rather than through the motor launcher.
  # Preserve native paths on all child argv, including Cargo and Python probes.
  export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
  run_check "Windows setup" python3 scripts/windows-setup.py
  export CARGO_TERM_COLOR=always
  BUN=bun
  if [[ "$offline" = 1 ]]; then
    export CARGO_NET_OFFLINE=true
  fi
  if [[ -z "$shard" || "$shard" = checks ]]; then
    windows_pre_test_checks "$offline"
    run_expect 4 "Windows operator filesystem workflows" bash scripts/ci-test-step.sh 10 \
      cargo test --locked --workspace --features credentials-module/windows-runtime-test-seam \
      --test windows_runtime -- --nocapture --test-threads=1
  fi
  if [[ "$shard" != checks ]]; then
    WINDOWS_CARGO_TEST_PROGRESS="$((1 - offline))" \
      run_expect 1 "Test" python3 scripts/test-parts.py run "${shard:-all}" ${one_at_a_time[@]+"${one_at_a_time[@]}"}
  fi
  if [[ -z "$shard" || "$shard" = rest ]]; then
    run_check "Client without transport" windows_client_without_transport
    # The kill-9, rotation and login targets are Unix-gated; Windows runs the migration
    # tools' tests in key_verify_takes_nothing and ck_key_move_lease from this command.
    run_expect 5 "Security-conformance suite (crash-safety seams)" \
      bash scripts/ci-test-step.sh 6 cargo test --locked "${packages[@]}" --features credentials-core/test-support,credentials-core/kill9-test-seam,credentials-core/rotate-test-seam,credentials-core/login-test-seam,credentials-core/migration-tools \
      --test kill9_mid_refresh --test rotate_crash_cut --test login_crash_cut --test key_verify_takes_nothing --test ck_key_move_lease
  fi
}

# Cheap refusals first: the checks that need no build, then the lints, then the tests.
windows_pre_test_checks() {
  local offline="$1"
  local install_args=(--frozen-lockfile)
  if [[ "$offline" = 1 ]]; then
    install_args+=(--offline)
  fi
  run_check "Inbound contract check" bash scripts/check-inbound-contracts.sh \
    "${CRED_SUBCONSCIOUS_ROOT:-../subconscious}/docs/push-sealed-payload.md"
  run_check "Endpoint hosts" python3 scripts/endpoint-hosts.py
  windows_git_check "File size" python3 scripts/check-file-size.py
  run_check "Path rendering" python3 scripts/check-path-rendering.py
  run_check "Check development binary execution names" python3 scripts/check-ckdev-execution.py
  run_check "Design doc status claims" python3 scripts/check-doc-status.py
  windows_git_check "Fixture line endings" python3 scripts/check-fixture-line-endings.py
  run_check "Threshold boundary controls" python3 scripts/threshold-controls.py
  run_check "Format check" windows_format
  run_check "Outside path deps" python3 scripts/check-outside-path-deps.py
  if [[ "$offline" = 0 || "$WINDOWS_MOTOR_HAS_OFFLINE_BUN_CACHE" = 1 ]]; then
    run_check "Bun install" "$BUN" install "${install_args[@]}"
    run_check "Bun build" "$BUN" run build
    run_check "Bun typecheck" "$BUN" run typecheck
    run_check "Bun test packages" env XDG_RUNTIME_DIR=/nonexistent CLAUSTRUM_SUBC_CONNECTION=/nonexistent/x.json \
      timeout 1200 "$BUN" test packages/client
  else
    local label reason="Windows jobs have no offline Bun cache yet; GitHub CI runs these"
    for label in "Bun install" "Bun build" "Bun typecheck" "Bun test packages"; do
      windows_unchecked "$label" "$reason"
    done
  fi
  run_check "Clippy" cargo clippy --locked --workspace --all-targets -- -D warnings
  run_check "Clippy (conformance seams)" cargo clippy --locked --workspace --all-targets \
    --features kill9-test-seam,rotate-test-seam,login-test-seam,migration-tools,import-prompt-seam,windows-runtime-test-seam -- -D warnings
  run_expect 1 "Windows Credential Manager round trips" env CK_NATIVE_STORE_TESTS=1 \
    bash scripts/ci-test-step.sh 10 cargo test --locked --workspace --test native_store -- --ignored --nocapture --test-threads=1
}

# Rebuild Cargo/libtest notices from their metadata, not from whole output lines:
# executable directories and test output belong only in the usual captured log.
windows_cargo_test_progress() {
  local LC_ALL=C line clean binary='' running=0 failure_dump=0 named=' ' reported=0
  local sgr=$'\033''\[[0-9;]*m'
  local start='^[[:blank:]]*Running[[:blank:]]+[^[:cntrl:]]+\.rs[[:blank:]]+\(([^[:cntrl:]]*[/\\])?([a-zA-Z0-9_-]+(\.exe)?)\)$'
  local suite='^running [0-9]+ tests?$'
  local name='[a-zA-Z0-9_-]+' test='[a-zA-Z_][a-zA-Z0-9_:]*'
  local report="^  \\[test progress\\] (running $name|$name ended|$name: $test (running for over [0-9]+ seconds|finished))$"
  local failed_name='^    [a-zA-Z_][a-zA-Z0-9_:]*( - should panic)?$'
  local finished='^test ([a-zA-Z_][a-zA-Z0-9_:]*) \.\.\. (ok|FAILED)'
  local slow='^test ([a-zA-Z_][a-zA-Z0-9_]*(::[a-zA-Z_][a-zA-Z0-9_]*)*) has been running for over ([0-9]+) seconds$'

  while IFS= read -r line || [[ -n "$line" ]]; do
    printf '%s\n' "$line" || return
    clean="${line%$'\r'}"
    while [[ "$clean" =~ $sgr ]]; do
      clean="${clean/"${BASH_REMATCH[0]}"/}"
    done
    # test_programs.py reports every program itself, and prints one that shared the machine
    # only after it ended. So pass its reports on and look for no others.
    if [[ "$clean" =~ $report ]]; then
      reported=1
      printf '%s\n' "$clean" >&3
    fi
    [[ "$reported" == 0 ]] || continue
    # After a failure the test harness prints what the failed tests wrote, and that may look
    # like progress. Its own words come again at the end: `failures:`, the names, the result.
    # Only a result in that place ends the dump, and then the next program is followed.
    if [[ "$clean" == failures: || "$clean" == 'failures (time limit exceeded):' ]]; then
      failure_dump=$((failure_dump == 0 ? 1 : 2))
      continue
    elif [[ "$failure_dump" == 2 && "$clean" == 'test result: FAILED.'* ]]; then
      failure_dump=0
    elif [[ "$failure_dump" != 0 ]]; then
      [[ -z "$clean" || "$clean" =~ $failed_name ]] || failure_dump=1
      continue
    fi
    if [[ "$clean" =~ $start ]]; then
      binary="${BASH_REMATCH[2]}"
      running=0
      printf '  [test progress] running %s\n' "$binary" >&3
    elif [[ -n "$binary" && "$clean" =~ $suite ]]; then
      running=1
    elif [[ "$clean" == 'test result:'* ]]; then
      running=0
      [[ -z "$binary" ]] || printf '  [test progress] %s ended\n' "$binary" >&3
      binary=''
    elif [[ "$running" == 1 && "$clean" =~ $slow ]]; then
      printf '  [test progress] %s: %s running for over %s seconds\n' \
        "$binary" "${BASH_REMATCH[1]}" "${BASH_REMATCH[3]}" >&3
      named+="${BASH_REMATCH[1]} "
    elif [[ "$running" == 1 && "$clean" =~ $finished && "$named" == *" ${BASH_REMATCH[1]} "* ]]; then
      # ci-test-step.sh lists the named tests for which this line never came.
      printf '  [test progress] %s: %s finished\n' "$binary" "${BASH_REMATCH[1]}" >&3
    fi
  done
}

windows_git_check() {
  local label="$1"; shift
  if [[ -e .git ]] && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    run_check "$label" "$@"
  else
    windows_unchecked "$label" "Git metadata unavailable in this Windows checkout (.git missing or unusable)"
  fi
}

windows_unchecked() {
  local label="$1" reason="$2"
  printf '\n=== %s: UNCHECKED ===\nSKIPPING %s: %s\n' "$label" "$label" "$reason"
  GATE_UNCHECKED="${GATE_UNCHECKED:-}$label ($reason) "
  record_arm "$label" 0 unchecked
}

windows_format() {
  local pkgs
  pkgs=$(cargo metadata --no-deps --format-version 1 \
    | python3 -c 'import json,sys; print(" ".join("-p "+p["name"] for p in json.load(sys.stdin)["packages"]))') || return
  test -n "$pkgs" || { echo "empty format scope; refusing" >&2; return 1; }
  echo "format scope: $pkgs"
  # shellcheck disable=SC2086
  cargo fmt $pkgs -- --check
}

windows_client_without_transport() {
  cargo build --locked -p cortexkit-claustrum-client --no-default-features || return
  run_expect 50 "Client without transport tests" \
    bash scripts/ci-test-step.sh 5 cargo test --locked -p cortexkit-claustrum-client --no-default-features
  local tree forbidden
  tree="$(cargo tree --locked -p cortexkit-claustrum-client --no-default-features -e normal --prefix none --color never)" || return
  if forbidden="$(printf '%s\n' "$tree" | grep -E '^(subc-transport|subc-os|tokio) v')"; then
    echo "client_no_default_features_excludes_transport: FAILED" >&2
    printf '%s\n' "$forbidden" >&2
    return 1
  fi
  echo "client_no_default_features_excludes_transport: passed (3 forbidden packages absent)"
}
