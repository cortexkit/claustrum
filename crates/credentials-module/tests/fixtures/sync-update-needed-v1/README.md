# A synced name that waits for an update

For Alfonso Desktop, the iPhone app and the command line.

Two computers share a key and a secret. One of them is updated to a later CortexKit, which
changes both in a way that this vault can't read. `cases.json` records what this vault then
answers on the desktop routes.

- `listed`: `secret.list` and `connectors.list`. The row stays, with its earlier value, and its
  `sync` carries `update_needed: true`. The member is absent on every other row. `sync.items`
  lists only the versions that this vault can read: here another computer's, which isn't in
  use. The list can also be empty, so don't take an empty list for a name that isn't synced.
- `refused`: removing the key, choosing a version, and asking to delete the secret. Each one
  answers `sync_update_needed` / `permanent`, and changes nothing.

What an app does with it: show on the row that this computer must be updated, for example with
the message of the refusal, and offer no change, removal or choice for that name. Using the key
goes on. After the update the member disappears by itself.

`sync.update_needed` comes in the same place in `ck auth list --json` and `admin.status`.

The values are inert, and none of them appears in the file. `SHA256SUMS` pins the recorded
bytes. To regenerate this version only:

```sh
CK_EMIT_SYNC_CONFLICT_LISTING_FIXTURES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum a_name_that_waits_for_an_update_is_marked_and_every_change_is_refused
```
