# Working in claustrum

Standing rules for workers in this repository. They answer the questions workers ask most,
so you can act without waiting for a reply. If your brief contradicts this file, follow the
brief.

## Repository boundary

Read and search only this checkout. The same rule applies to searches you delegate
through the `sidekick` tool. If you need to know whether another project depends on
particular words or examples, ask the agent who assigned the work to check with that
project's owner. You can use the contract copies and examples supplied here.

## Building and testing

- Hand-written source files must stay below 5,000 lines (excluding Rust in-file test modules); `python3 scripts/check-file-size.py` checks the limit and existing exceptions.
- Build and test on the build server: use the bash tool with `runon: "linux,4c,8gb"`. Don't
  run cargo on the Mac. Keep the normal build directory; a separate `CARGO_TARGET_DIR`
  forces a cold build every run. If a job is refused for capacity (`runner_full`), nothing
  ran: resubmit at `linux,2c`, one job at a time, without asking.
- Build servers are shared and scarce. Run `cargo check` until the change compiles, then the
  narrow tests once, and lints and tests together in one last job before you deliver. Don't
  repeat a green run, and don't rerun a red one without a change. Ask for more memory only
  after a job ran out of it.
- A job can wait an hour for a server; that is normal, so wait, and never ask about sizes or
  waiting.
- A change that adds a store migration also changes two tests that pin the whole schema:
  the newest-migration literal and the per-table column lists in `store.rs`. Run
  `cargo test --locked -p credentials-core --features test-support --lib store::` before
  reporting, even when your own filter is narrower.
- Run only the tests for what you changed, by name or module filter, for example
  `cargo test --locked -p credentials-core --features test-support <filter>`. Never run a
  whole crate's suite, the workspace suite, `scripts/fast-check.sh` or `scripts/gate.sh`:
  the head runs the full suite once, over several merged deliveries. If a test outside your
  change fails, rerun that one test by name on your base commit, never the suite.
- To format, run `cargo fmt --all` on the build server with `return_paths` listing every
  Rust file you changed, so the formatted files come back; a build-server job's file
  changes are otherwise discarded. Don't format on the Mac.
- Before you deliver, also run: `cargo fmt --all -- --check`; clippy with
  `--all-targets -- -D warnings` for every crate you touched, adding
  `--features credentials-core/test-support` for the vault crates (`credentials-core`,
  `credentials-module`, `claustrum-daemon`, `claustrum-cli`, `claustrum-outbound`). The Rust client (`cortexkit-claustrum-client`) does
  not depend on them: run its clippy once as is and once with `--no-default-features`.
  Also run `python3 scripts/endpoint-hosts.py`; the script tests in
  `scripts/tests` for any script you touched; and `bun test` on the test files you changed
  plus `bun run typecheck` if you touched `packages/`. Report which checks ran and their
  results.
- A filtered test run that takes more than about 15 minutes means the filter is too broad.
  Don't wait on it in a loop; narrow it.
- Run a sidekick comment review on your changes before delivering, and fix what it flags.
- A bug fix ships with a test that fails without the fix. Say how you showed it failing.
- No mutation-testing work: the `ckdev-mutate` catalogue (`mutations.toml`) was removed
  from this repository.

## Pre-approved: do these without asking

- **Test-only hosts.** A new test that names a host fails `scripts/endpoint-hosts.py`. Run
  `python3 scripts/endpoint-hosts.py --update` locally (it needs no cargo), check the diff
  adds only your test file's rows, and commit it.
- **Schema pins.** A new migration moves the tests that pin the newest migration number.
  Advance those pins. Never rewrite a historical schema snapshot or an old migration.
- **Generated files.** `docs/endpoint-hosts.txt` and `docs/domain-separators.txt` are
  written by `scripts/endpoint-hosts.py`, never by hand.
- **Vector files** that a test generates and pins (rerun the test with
  `CK_EMIT_SECRET_VECTORS=1`): regenerate them with their generator when the change is the
  one your brief asked for, and list each changed case in your report. Never hand-edit one.
  Build-server Linux jobs can't write tracked files, so name each regenerated file in the
  bash tool's `return_paths`; that's the only way the new bytes reach your checkout.
- **Dependency bumps your brief allows.** Edit the `Cargo.toml` line, then run the build on
  the build server with `Cargo.lock` named in `return_paths`; Cargo rewrites the lock
  offline and the updated file comes back. Without that, the job's read-only `Cargo.lock`
  makes Cargo fail with "Operation not permitted". Check the lock diff moves only the
  packages your brief names, with one version of each `subc-*` crate.
- **Line endings.** Files whose exact bytes are tested go under a `-text` rule in
  `.gitattributes` (fixtures, golden and vectors directories are already covered).
- **Limits.** A new numeric limit needs a test on both sides of its boundary (the last
  accepted value and the first refused one), registered in `docs/threshold-controls.txt`,
  which `scripts/threshold-controls.py` checks.
- **New daemon source files.** A new file under `crates/claustrum-daemon/src/` must be
  classified in the source list of `the_manifest_shows_no_read_surface_op_can_trigger_a_send`
  (`crates/credentials-module/tests/federation/admin.rs`): may or may not name the transfer
  sender. Filtered test runs skip that test, so a missing entry otherwise surfaces only in
  the fast check. Run it by name when you add a file.
- **Log lines.** If you add, change or remove a log line in a crate of the daemon,
  give it an explicit `target:` and regenerate
  `crates/credentials-module/doctor-manifest.json`. The test
  `doctor_manifest_matches_the_log_templates_in_source` prints the command. Also run
  `every_daemon_output_site` by name.
- **Text a person reads.** Recorded terminal output and refusals are compared byte for byte.
  Search `crates/*/tests` for the old wording, and run each test you find by name.
- **Help pages.** A new or changed `ck auth` verb updates its help page and the verb table,
  and keeps every help line within 80 columns.
- **Test timing.** Tests check order and outcome, not duration. Wait on explicit signals.
  Federation tests use `crates/credentials-module/tests/federation/support.rs`
  (`wait_for_signal`, `wait_until`, `resolved_after_advance`). Never add a real-time sleep.

## Ask first

- Any change to a wire shape: request or reply fields, error codes or classes, or which
  refusals look alike.
- Authorization, grants, principals, or anything that decides who may read, sign, open or
  seal.
- The audit chain, the master key, record sealing, or anything a restored backup depends on.
- Published sample sets other repos pin, beyond the cases your brief names: anything in a
  `tests/vectors/` directory, and the wire fixtures in
  `crates/credentials-module/tests/fixtures/` (`enrollment_wire_contract.json`,
  `federation_wire_contract.json`, `deposit_cookie_wire_contract.json`).
- `Cargo.lock` changes other than adding the packages your brief allows.
- Editing files outside your assigned paths. Ask, and name the file and why.

## Never

- Commit any `.cortexkit/` file other than this one. Git tracks only `WORKER.md` there.
- Print, log or commit a secret, including test keys outside test-only code.
- Weaken an assertion to make a test pass.
