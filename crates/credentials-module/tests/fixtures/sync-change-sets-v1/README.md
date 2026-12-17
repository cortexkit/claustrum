# Sync change sets v1

These exchanges come from the vault's Desktop, signed-admin, phone, and module
handlers. `changes.json` shows a single live version, a successful delete,
and refusals for a missing set, an added item, a raised version, and different
live values. For signed admin, the recorded `params` are the operation body
carried inside the per-session authenticated wrapper.

`phone.json` records a mixed batch refused after the vault received a Computer
Box ID. The v1 envelope was signed before that transition. The test verifies
that neither secret was deleted, then checks the v2 statement and commits it.
The recorded v2 is decoded, with fixture values substituted for the randomly
generated request, incarnation and item IDs. `module-cookie.json` shows a
module re-deposit replacing a conflicted value without a reviewed set. Its
cookie is inert fixture material. `login.json` records a key-mode session
started with a matching set that fails when the reviewed version rises before
completion.

Run the `sync_change_sets` tests in `credentials-module` with `--features
test-support` and `CK_EMIT_SYNC_CHANGE_SET_FIXTURES=1` to record the cases.
Run `sha256sum README.md changes.json login.json module-cookie.json phone.json > SHA256SUMS`
in this directory after recording. Without the environment variable, the tests
compare their responses to the pinned files.
