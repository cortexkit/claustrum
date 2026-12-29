#!/usr/bin/env bash
# Build and sign the vault's release binaries with their source revision stamped in.
#
# WHY THIS EXISTS RATHER THAN A cargo build INCANTATION IN THE RUNBOOK: three things
# have to be true of every release binary, and each has silently failed at least once.
#
#   1. IT MUST NAME ITS SOURCE. `--version` used to print only CARGO_PKG_VERSION, a
#      constant unchanged in the project's lifetime, so it answered "is this ck-auth"
#      and never "which ck-auth". LC_UUID cannot substitute: measured 2026-08-12, the
#      same commit built in the main tree and in a worktree gave different UUIDs, so it
#      identifies a (commit, path, toolchain) triple and cannot name a commit.
#
#   2. IT MUST BE SIGNED WITH A PINNED IDENTIFIER. macOS's default adhoc identifier is
#      `<name>-<hex of LC_UUID>`, which changes on every link, and macOS binds privacy
#      grants to it -- so an unpinned release silently revokes fleet-wide grants with no
#      prompt and no error.
#
#   3. IT MUST COME FROM A COMMITTED TREE. Otherwise the stamped revision names a commit
#      whose contents are not what was built, which is worse than `unknown`: it is a
#      confident wrong answer, and the whole point of the stamp is to be trusted during
#      an incident.
#
# Refuses rather than warns on a dirty tree, because a warning at build time is read
# hours later at deploy time, by which point the binary looks like any other.

set -euo pipefail
# Bash 3.2 can give EXIT traps status 0 after a nounset error. Only an explicit
# completion flag distinguishes success from an abort, including empty arrays.
finished=0
FAST=0
case "${1:-}" in
  --fast) FAST=1; shift ;;
  --help|-h)
    echo "Usage: PROBE='<live check or none: reason>' $0 [--fast]"
    echo "--fast: check and build a clean local commit before landing; full gate/CI follow live acceptance."
    finished=1; exit 0 ;;
esac
[ "$#" -eq 0 ] || { echo "Unknown argument: $1" >&2; exit 1; }
if [ -z "${PROBE:-}" ]; then
  echo "REFUSING: no reachability probe given; set PROBE to the live check or 'none: <reason>'." >&2
  exit 1
fi
cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
  echo "REFUSING: the tree has uncommitted changes." >&2
  echo "  A stamped revision must name the source that was actually built." >&2
  git status --short >&2
  exit 1
fi

# AND THE CLEAN-TREE CHECK ABOVE IS NOT ENOUGH ON ITS OWN, measured 2026-09-17.
# A binary was staged and installed from a feature branch carrying 2,036 lines
# committed by a sibling repository's agent in this working tree. The tree was
# clean -- the work was COMMITTED, which is exactly what `git status` cannot see
# -- so this refusal never fired, and the CLI on the operator's PATH ran code
# that had never been on the default branch or through CI.
#
# A release stamps a revision consumers trust, so it must be cut from the branch
# that is reviewed. Overridable because there is a legitimate case (bisecting a
# regression, proving a fix before it lands), and that case wants the override
# LOUD in the operator's scrollback rather than silent.
BRANCH="$(git symbolic-ref -q --short HEAD || echo '<detached>')"
if [ "$FAST" = 0 ] && [ "$BRANCH" != "master" ] && [ "${CK_RELEASE_ALLOW_BRANCH:-}" != "1" ]; then
  echo "REFUSING: on branch '${BRANCH}', not master." >&2
  echo "  A feature-branch release ships commits that have not landed or passed CI." >&2
  echo "  Deliberate? re-run with CK_RELEASE_ALLOW_BRANCH=1" >&2
  exit 1
fi
if [ "$BRANCH" != "master" ]; then
  echo "*** BUILDING FROM BRANCH '${BRANCH}', NOT master (fast=$FAST) ***" >&2
fi

# THIRD GUARD: is this commit one that CI has ever seen?
#
# The clean-tree check catches UNCOMMITTED work. The branch check catches COMMITTED work
# on the wrong branch. Neither catches a commit that is on master locally and nowhere
# else -- a clean tree, the right branch, ahead of the remote, every other guard green.
#
# MEASURED, not hypothetical. On 2026-09-19 I committed 773db75, staged it, and placed it
# on the running daemon at 20:42:40. It reached origin/master at 20:54:36. So this vault
# served a binary for twelve minutes that no CI run had ever evaluated. It passed later,
# which is ordering luck rather than a property of the process.
#
# The sharper half is the consumer's: a deployed binary is a CLAIM ABOUT WHAT OTHERS CAN
# FETCH AND REPRODUCE. A local-only commit cannot be fetched, so the claim is false even
# when the code is perfect.
#
# Placed HERE, above the build, because that takes minutes -- a guard that
# refuses after the expensive work teaches people to skip the script.
ORIGIN_FETCH=ok
git fetch --quiet origin master 2>/dev/null || ORIGIN_FETCH=failed
ORIGIN_MASTER="$(git rev-parse --verify origin/master 2>/dev/null || echo unknown)"
ON_ORIGIN_MASTER=unknown
if [ "$ORIGIN_MASTER" != unknown ]; then
  ON_ORIGIN_MASTER=false
  if git merge-base --is-ancestor HEAD "$ORIGIN_MASTER" 2>/dev/null; then
    ON_ORIGIN_MASTER=true
  fi
fi
if [ "$ON_ORIGIN_MASTER" != true ] && [ "$FAST" = 0 ]; then
  if [ "${CK_RELEASE_ALLOW_UNLANDED:-}" != "1" ]; then
    echo "REFUSING: HEAD is not an ancestor of origin/master." >&2
    echo "  HEAD           $(git rev-parse --short HEAD)" >&2
    echo "  origin/master  $(git rev-parse --short origin/master 2>/dev/null || echo '<unknown>')" >&2
    echo "  A clean tree on master can still be a commit CI has never seen. Land it first" >&2
    echo "  with scripts/train-push.sh, or re-run with CK_RELEASE_ALLOW_UNLANDED=1." >&2
    exit 1
  fi
  echo "*** STAGING A COMMIT CI HAS NOT EVALUATED -- override in effect ***" >&2
fi

# The fast lane checks this exact committed tree. Published/default builds retain the
# staged-artifact tests, which need the binaries this script is about to build.
CHECKED_REV="$(git rev-parse HEAD)"
if [ "$FAST" = 1 ]; then
  echo "FAST LOCAL BUILD: full gate and CI must follow deployment and live acceptance."
  bash scripts/fast-check.sh
fi
if [ -n "$(git status --porcelain)" ] || [ "$(git rev-parse HEAD)" != "$CHECKED_REV" ]; then
  echo "REFUSING: source changed during checks; commit it and check again." >&2
  exit 1
fi

# FULL 40-HEX, NOT --short. This value is stamped into CK_BUILD_REV and becomes the
# manifest's build_git_sha, whose canonical form under subc-protocol 0.17 is 40 lowercase
# hex -- a 7-char abbreviation is a ProvenanceFormError, so the constructor omits the
# whole block rather than publish it. The CI release workflow already stamped the full
# sha while this script stamped seven, which meant the SAME FIELD had two producers and
# only one conformed: invisible from whichever you inspected, and the deployed daemon was
# built by the nonconforming one.
REV="$(git rev-parse HEAD)"
echo "building at ${REV}"

# The current checkout revision names the binary sources and Cargo.lock pins
# every dependency compiled into them; no sibling revision is needed.
# --locked so the build cannot silently resolve a different dependency set than CI did.
# Isolate the stamped graph: unstamped gate/acceptance builds must not invalidate
# core's option_env!("CK_BUILD_REV") and rebuild the release profile on every switch.
# Scope this to the stamped command; debug verification reuses the gate's target.
CK_BUILD_REV="$REV" CARGO_TARGET_DIR=target/stamped cargo build --locked --release -p credentials-module \
  --bin ck-claustrum --bin ck-auth

# COPY OUT OF target/ BEFORE PUBLISHING ANYTHING ABOUT THESE FILES.
#
# target/stamped/release/ belongs to cargo, and a later stamped build silently
# overwrites what is in it. Measured the hard way: an e2e run with `--release` REBUILT
# ck-claustrum on top of a staged, signed artifact, so a sha published from that path
# stopped describing the file within one command. A hash is a promise about a specific
# byte sequence; publishing one for a path a build tool owns is a promise nobody can
# keep.
#
# The staging dir is keyed by revision, so two builds of one commit land in the same
# place and a different commit cannot quietly replace the first.
# WHY target/staged AND NOT target/stamped/release: a later stamped build
# recompiles the binary IN PLACE, after the sha has been computed. You publish a
# hash that no longer names the file, and nothing errors. Cargo does not write
# build output here, so the hashes stay true.
#
# THIS IS NOT OUTSIDE CARGO'S REACH, and an earlier version of this comment said
# it was. `cargo clean` removes the WHOLE target directory: measured 2026-08-16
# with `cargo clean --dry-run -v`, which names these staged paths in its removal
# list. Two different hazards, and only one is fixed by this placement:
#   OVERWRITE (cargo's release output) -- silent, corrupts a published hash, artifact
#     still present and wrong. This is the one that placement fixes.
#   DELETION (anywhere under target/) -- loud, file simply gone, recoverable by
#     re-running this script at the named rev. Accepted, not fixed.
# If a stage ever needs to survive a clean, it has to leave target/ entirely.
STAGE="target/staged/${REV}"
mkdir -p "$STAGE"
printf 'claustrum=%s\nfast_path=%s\non_origin_master=%s\norigin_master=%s\norigin_fetch=%s\n' \
  "$REV" "$FAST" "$ON_ORIGIN_MASTER" "$ORIGIN_MASTER" "$ORIGIN_FETCH" > "$STAGE/build-info.txt"

# PRUNE OLD STAGES. Each is ~16MB of two binaries and they accumulate silently --
# 15 of them (242MB) had piled up before anyone looked, because nothing in the
# deploy loop ever removes one and a stale stage is invisible until you measure.
#
# Keeping three is not a disk decision. A stage exists so the sha you published can
# still be checked against the file it named; once three deploys have happened the
# older ones answer a question nobody is asking, and every one of them is
# reproducible by re-running this script at that rev.
#
# AND NEVER PRUNE THE DEPLOYED REV, whatever its age. Normally it is the newest and
# survives anyway -- but stage two revs whose gates fail and the one stage you would
# actually want to diff against is the one that ages out. The script does not have to
# guess which that is: it asks the deployed binary, which is the same
# ask-the-artifact instrument the acceptance legs use.
DEPLOYED_BIN="${HOME}/.local/share/cortexkit/bin/ck-auth"
DEPLOYED_REV=""
if [ ! -e "$DEPLOYED_BIN" ]; then
  echo "No deployed ck-auth: first deployment; no deployed stage needs retaining."
else
  deployed_rc=0
  deployed_version="$("$DEPLOYED_BIN" --version 2>&1)" || deployed_rc=$?
  DEPLOYED_REV="$(sed -nE 's/.*\(([0-9a-f]{7,})\).*/\1/p' <<< "$deployed_version")"
  if [ "$deployed_rc" -ne 0 ] || [ -z "$DEPLOYED_REV" ]; then
    echo "REFUSING: deployed ck-auth cannot name its revision (rc=$deployed_rc); pruning could remove its stage." >&2
    exit 1
  fi
fi
find target/staged -mindepth 1 -maxdepth 1 -type d -print0 2>/dev/null \
  | xargs -0 -r ls -dt 2>/dev/null \
  | tail -n +4 \
  | while read -r old; do
      case "$(basename "$old")" in
        "$(basename "$STAGE")") continue ;;
        "${DEPLOYED_REV:-__none__}") continue ;;
      esac
      # PREFIX MATCH BOTH WAYS, for the window where a 7-char deployed stamp coexists
      # with 40-char stage names. Exact equality alone would fail to recognise the
      # deployed stage during that transition and prune the one directory this guard
      # exists to protect -- a correctness bug that only appears once, which is exactly
      # the kind that ships.
      base="$(basename "$old")"
      if [ -n "${DEPLOYED_REV:-}" ] && {
           case "$base" in "$DEPLOYED_REV"*) true ;; *) false ;; esac ||
           case "$DEPLOYED_REV" in "$base"*) true ;; *) false ;; esac
         }; then
        continue
      fi
      rm -rf "$old"
    done

source scripts/lib/ckdev-binary.sh
SMOKE_SCRATCH="$(mktemp -d)"
trap '
  status=$?
  if [ "$status" -eq 0 ] && [ "${finished:-0}" -ne 1 ]; then
    echo "release-build.sh: exited before successful completion" >&2
    status=1
  fi
  rm -rf "$SMOKE_SCRATCH"
  exit "$status"
' EXIT
git cat-file blob "$REV:causes-claustrum.json" > "$SMOKE_SCRATCH/expected-causes.json"
for bin in ck-claustrum ck-auth; do
  cp "target/stamped/release/$bin" "$STAGE/$bin"
  # Pin the identifier. NEVER re-sign at the destination: a pin is not sticky, and one
  # `codesign --force --sign -` at placement reverts it to the derived form.
  #
  # HARDENED RUNTIME (`--options runtime`). Without it any same-UID process can attach a
  # debugger without a prompt and read this process's memory, which for the daemon is the
  # master key, every unsealed credential, and the launch secret. Ad-hoc is fine; the
  # runtime flag is what refuses the attach. Neither binary loads unsigned libraries or
  # uses JIT, so no entitlements file is needed: keychain resolution runs `security` as a
  # child process, which the runtime does not restrict.
  codesign --force --sign - --options runtime --identifier "$bin" "$STAGE/$bin"
  # Capture first, then match. Under `set -o pipefail`, `codesign ... | grep -q` fails
  # whenever grep exits on its first match before codesign finishes writing: codesign
  # takes SIGPIPE and the pipeline reports failure, so a correctly hardened binary was
  # refused intermittently.
  signature="$(codesign -dv "$STAGE/$bin" 2>&1)"
  case "$signature" in
    *flags=*runtime*) ;;
    *) echo "REFUSING: $bin was signed without the hardened runtime" >&2; exit 1 ;;
  esac
  if ! printf '%s\n' "$signature" | grep -qx "Identifier=$bin"; then
    echo "REFUSING: $bin has the wrong signing identifier" >&2
    exit 1
  fi
  # WRITE the digest beside the artifact, do not merely print it. A hash that exists
  # only in this script's output is a hash that reaches the placer as a CLAIM IN A
  # MESSAGE -- retyped, quotable, and unverifiable against anything at rest. The placer
  # needs a fact sitting next to the bytes it is about, which is the same reason a
  # manifest's rationale rides its signed row rather than a design doc.
  #
  # POSTSIGN, deliberately: codesign rewrites the Mach-O, so a digest taken before this
  # line describes a file that no longer exists on disk.
  # SHASUM FORMAT, NOT BARE HEX -- `<hex>  <name>`, which is what `shasum -c` parses.
  #
  # This file had `| cut -d' ' -f1`, so it wrote a lone 64-hex line and `shasum -c`
  # refused it with "no properly formatted SHA checksum lines found" -- which presents
  # as a FAILED INTEGRITY CHECK on a good binary, aimed at whoever bothers to verify.
  #
  # I had already fixed exactly this in .github/workflows/release.yml (67a6f22) and left
  # this producer alone. TWO PRODUCERS OF ONE ARTIFACT TYPE, one fixed: the same shape I
  # corrected a sibling seat for (their sidecars were shasum-format on linux and bare hex
  # on darwin) while carrying it here myself. When a fix lands on one emitter, the
  # question is not whether it is correct -- it is who ELSE emits this.
  (cd "$STAGE" && shasum -a 256 "$bin" > "$bin.sha256")
  # VERIFY BY REPLAYING THE CONSUMER'S COMMAND rather than re-deriving the digest and
  # string-comparing. Recomputing a hash twice only proves I can compute a hash twice; it
  # never exercises the FILE'S FORMAT, which is how the bare-hex sidecars shipped past a
  # green check in the first place.
  (cd "$STAGE" && shasum -c "$bin.sha256" >/dev/null) || {
    echo "REFUSING: $bin.sha256 is not parseable by the command a verifier runs" >&2
    exit 1
  }
  smoke_binary="$(ckdev_binary "$STAGE/$bin" "$SMOKE_SCRATCH")"
  if ! "$smoke_binary" --causes > "$SMOKE_SCRATCH/reported-causes.json" ||
     ! cmp -s "$SMOKE_SCRATCH/expected-causes.json" "$SMOKE_SCRATCH/reported-causes.json"; then
    echo "REFUSING: $bin --causes does not emit the committed causes-claustrum.json bytes" >&2
    exit 1
  fi
  printf '%-14s rev=%s sha256=%s\n' \
    "$bin" \
    "$("$smoke_binary" --version | sed -E 's/.*\((.*)\)/\1/')" \
    "$(awk '{print $1}' "$STAGE/$bin.sha256")"
done

# EXERCISE THE STAGED FILE, not the source it came from.
#
# `cargo test` spawns a binary it builds for the test run, so a green suite is
# evidence about the SOURCE and none at all about these bytes -- proven by deleting a
# staged artifact and watching all eight arms pass. CRED_DAEMON_BIN points the same
# arms at the exact file, under a real supervisor. Nothing else runs a release daemon
# before it replaces a production one, and a binary that panics at startup would
# otherwise first announce itself as an outage.
#
# Skipped when the sibling subc-core is absent (the suite's own graceful skip), which
# is why the summary line below states whether it ran rather than assuming it did.
echo
echo "verifying the staged artifacts..."

# BOTH binaries, and as a PAIR. Verifying a staged daemon while driving it with a
# cargo-built CLI proves neither: the two are deployed together and the wire between
# them is exactly where a mismatched build would show.
#
# ck-auth is the higher-stakes half. It is what an operator reaches for during an
# incident and the only thing that takes the single-writer lease to mutate the vault,
# so a broken artifact is discovered while trying to repair something else.
verify() {
  local label="$1"; shift
  local log
  log="$(mktemp "$SMOKE_SCRATCH/verify.XXXXXX")"
  if CRED_REQUIRE_DAEMON=1 \
     CRED_DAEMON_BIN="$PWD/$STAGE/ck-claustrum" \
     CRED_CLI_BIN="$PWD/$STAGE/ck-auth" \
     "$@" >"$log" 2>&1; then
    grep -E '^test result' "$log" | sed "s/^/  ${label}: /"
  else
    echo "STAGED ARTIFACT FAILED VERIFICATION (${label}) -- do not deploy it" >&2
    tail -30 "$log" >&2
    rm -f "$log"
    exit 1
  fi
  rm -f "$log"
}

if [ "$FAST" = 0 ]; then
  verify "daemon e2e" cargo test --locked -p credentials-module --test real_daemon_e2e \
    -- --ignored --test-threads=1
  verify "admin cli " cargo test --locked -p credentials-module --test cli_admin
else
  echo "SKIPPED staged daemon/admin suites (--fast): run live acceptance, then the full gate and CI."
fi

# THE BOUNDARY OF WHAT THE ABOVE PROVES, enforced rather than remembered.
#
# A test reaching through a `cfg(debug_assertions)` seam is structurally incapable of
# verifying a release artifact: the seam is compiled out, so the arm either fails
# against the staged binary or -- worse -- passes without exercising what it names.
# Those arms are enumerable in advance by grepping for the cfg, which is what this
# does. The scan matches debug_assertions anywhere inside a cfg(...), so combined
# forms such as cfg(all(debug_assertions, feature = "test-support")) count too. The
# known seams, and what their test arms do against a staged artifact:
#
#   1  api_key_login.rs        validation bypass; its arm skips under CRED_CLI_BIN
#   4  browser_login.rs        fake OAuth endpoints, and the callback address a test
#                              asks the kernel for (port 0); login arms skip under
#                              CRED_CLI_BIN
#   3  github_apps.rs          GitHub API redirect; its arms skip under CRED_CLI_BIN
#   4  google_login.rs         fake Google endpoints and the port-0 callback, covered by
#                              the login-arm skips; and the Google Workspace sign-in's
#                              recorded replies and userinfo address, exercised only by
#                              the login oracle (tests/login_oracle.rs), which always
#                              runs the Cargo-built debug CLI, never the staged artifact
#   5  login_cli.rs            swapping a provider's OAuth endpoints for a test's fake
#                              ones, and the port-0 callback; covered by the login-arm
#                              skips. Also a fixed wall clock and recorded provider
#                              replies for the login oracle (tests/login_oracle.rs),
#                              which always runs the Cargo-built debug CLI, never the
#                              staged artifact
#   1  admin_surface.rs        a desktop-stamped bind for the operator audit test,
#                              which runs in-process, never against the artifact
#  18  login_daemon.rs         the vault's login sessions: an injected clock, session
#                              id randomness, HTTP replies and listener port; test
#                              replacements for a provider's API-key check and OAuth
#                              endpoints; hooks that let a test see when a save waits
#                              for the credential's lock and when the record is
#                              written; and its two test modules. Its tests run
#                              in-process, never against the artifact
#  13  import_picker.rs        scripted prompts and injected commits; release builds
#                              never compile them, even with import-prompt-seam on
#   1  token_key_create.rs     its test module (media choice on desktop key creation);
#                              runs in-process, never against the artifact
#   1  recovery.rs             fixed entropy for the password-file vector; its
#                              fixture test runs in-process, never against the artifact
#   1  system_credential.rs    another program in place of systemd-creds (Linux only);
#                              tests/cli_key_way.rs always runs the Cargo-built debug
#                              CLI, never the staged artifact
#   1  claustrum-cli/src/lib.rs
#                              its test module for replacing a login; runs in-process,
#                              never against the artifact
#   4  Windows-only seams      store_metadata.rs, test_support.rs, keys_cli.rs and
#                              claustrum-cli/src/lib.rs; never compiled into this macOS build
#
# The resolver's explicit keychain file is restricted to macOS unit tests (cfg(test)),
# not a debug-assertions seam. Its pseudo-terminal test runs the unit test executable,
# not a staged artifact.
# The long_lived_plan.rs cadence test injects Tokio's paused clock and a profile
# transport in-process (cfg(test)); it does not run against a staged daemon.
# Recovery-key tests pause or fail file seals (recovery_passkey_route.rs and
# recovery_file_route.rs), observe the password move (recovery_file_route.rs), and
# pause derived-key release (recovery_route.rs) or create confirmation
# (recovery_create_route.rs). These hooks are cfg(test) only and run in-process,
# so they do not add to the debug-assertions count.
#
# A NEW seam silently NARROWS artifact verification while every line above still prints
# green, so the count is pinned. Raising it means deciding what the matching test arm
# does under an override -- skip with a printed reason, or be rewritten not to need the
# seam -- rather than discovering the narrowing at some later deploy.
KNOWN_DEBUG_SEAMS=57
seams="$(grep -rcE 'cfg\(.*debug_assertions' crates/*/src --include='*.rs' 2>/dev/null \
  | awk -F: '{n += $2} END {print n + 0}')"
if [ "$seams" -ne "$KNOWN_DEBUG_SEAMS" ]; then
  echo "REFUSING: found ${seams} cfg(debug_assertions) seams, expected ${KNOWN_DEBUG_SEAMS}." >&2
  echo "  Each one is a place artifact verification cannot reach. Decide what the" >&2
  echo "  matching test arm does under CRED_CLI_BIN / CRED_DAEMON_BIN, then update" >&2
  echo "  KNOWN_DEBUG_SEAMS in this script." >&2
  grep -rnE 'cfg\(.*debug_assertions' crates/*/src --include='*.rs' >&2
  exit 1
fi
echo "  debug seams: ${seams} (known; each test arm that needs one skips with a printed reason)"

if [ "$FAST" = 0 ]; then
  echo "  the STAGED artifacts passed, not merely the source they were built from"
else
  echo "  signed local artifacts only; staged daemon/admin verification was NOT run"
fi

# THE REACHABILITY PROBE, and the script refuses without one.
#
# Every acceptance leg asks whether the right bytes are in the right place. None
# asks whether the BEHAVIOUR reached production, and that gap has been the half
# that mattered on two consecutive placements: a CLI fix accepted on all ten legs
# while its effect stayed invisible, because the logic ran in the daemon and only
# the CLI had been placed.
#
# It cannot be derived. The placer knows which binaries moved; only the REQUESTER
# knows which behaviour changed and what proves it. So the probe is an input, and
# a build that cannot name one has to say so explicitly -- "none" with a reason is
# an acceptable answer and an unanswered prompt is not, because the whole failure
# mode is a step everybody assumes someone else did.
if [ -z "${PROBE:-}" ]; then
  echo >&2
  echo "REFUSING: no reachability probe given." >&2
  echo >&2
  echo "  Set PROBE to a command whose output proves the change is LIVE, e.g." >&2
  echo "    PROBE='ck auth remove --id X should print \"1 handle(s)\"' $0" >&2
  echo >&2
  echo "  If this build changes no observable behaviour, say so and why:" >&2
  echo "    PROBE='none: comment-only in store.rs, no executable change' $0" >&2
  echo >&2
  echo "  It cannot be derived from the diff: the placer sees which binaries" >&2
  echo "  moved, and only you know which behaviour to look for afterwards." >&2
  exit 1
fi

echo
echo "staged in ${STAGE}/ -- outside cargo's reach, so these hashes stay true."
echo "built against: $(tr '\n' ' ' < "$STAGE/build-info.txt")(also in ${STAGE}/build-info.txt)"
# PLACE BY RENAME. This line said "copy into place with a plain cp" until 2026-09-13,
# and it is read at the exact moment someone is about to place a binary -- so it is more
# load-bearing than the runbook paragraph that said the same thing. `cp` rewrites the
# destination IN PLACE, leaving the inode unchanged; over a running image that invalidates
# the signature of the mapped pages and the placed file SIGKILLs on exec (rc=137, no
# output) while the daemon keeps serving from its old mapping. Measured, with the control
# that rules out "cp breaks ad-hoc signatures": the same bytes copied to a FRESH path ran
# rc=0.
echo "Place by RENAME, never a plain cp over the destination:"
echo "  cp ${STAGE}/<bin> <dest>.incoming && mv -f <dest>.incoming <dest>"
echo "  (cp rewrites in place: the placed file SIGKILLs on exec while the daemon serves on,"
echo "   and the unchanged inode makes the running-inode acceptance leg pass for the wrong"
echo "   reason. Rename is atomic and allocates a new inode.)"
echo "Do NOT re-sign at the destination -- a pinned identifier is not sticky."
echo "Then verify AFTER placement by EXECUTING the placed file and checking rc:"
echo "  <dest> --version reports ${REV}, and codesign -dv <dest> shows the pinned Identifier."
echo "  (rc=137 with empty output is a dead placement, not a quiet command.)"
echo
echo "reachability probe: ${PROBE}"
echo "  ^ include this line VERBATIM in the staging request. The placer runs it as"
echo "    a standard leg; it is the only one that proves the change is live rather"
echo "    than merely placed."
finished=1
