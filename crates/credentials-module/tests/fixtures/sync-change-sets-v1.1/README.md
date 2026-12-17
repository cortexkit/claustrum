# Sync change sets v1.1

These exchanges come from the vault's Desktop, signed-admin and phone handlers,
recorded after the vault learned the `statement_outdated` refusal. A change
without `items`, the form that predates reviewed sets, that targets a name
which exists and is synced on this vault is refused with `statement_outdated`.
Nothing changes. The client must be updated, and the person reviews the name
again.

`changes.json` has the same cases as v1, except that `missing` (an
`admin.remove` without `items` for a synced name) now records
`statement_outdated`. The new `unknown` case shows that the same request for a
name with no row still gets `not_found`. A set that no longer matches still gets
`not_found`. For signed admin, the recorded `params` are the operation body
carried inside the per-session authenticated wrapper.

`phone.json` records a mixed batch refused after the vault received a Computer
Box ID. The v1 envelope was signed before that transition, and one of its v1
statements names a secret that is now synced, so the whole batch is refused with
`statement_outdated` and its fixed message. Neither secret is deleted. The
recorded v2 is decoded, with fixture values substituted for the randomly
generated request, incarnation and item IDs.

`login.json` and `module-cookie.json` did not change and stay in
[v1](../sync-change-sets-v1/). The v1 files are pinned unchanged: their tests
check that the only difference is `statement_outdated` in place of the earlier
`not_found`.

Run the `sync_change_sets` tests in `credentials-module` with `--features
credentials-core/test-support` and `CK_EMIT_SYNC_CHANGE_SET_FIXTURES=1` to
record the cases. Run `sha256sum README.md changes.json phone.json > SHA256SUMS`
in this directory after recording. Without the environment variable, the tests
compare their responses to the pinned files.
