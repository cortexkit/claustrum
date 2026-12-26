# Keeping a key or a secret on one computer, from the phone (v1)

On the computer, a person can keep a saved key or a Fonso's secret "on this computer
only", or share it with their other computers again. These samples show the paired phone
doing the same. The tag for this set is `manage-this-computer-only-v1.1`. It differs from
`manage-this-computer-only-v1` in the titles and descriptions, which no longer say "phone",
in the caller of `not_found.caller`, and in `sync_not_ready`, which now says which setting is
off. The phone apps
read the requests, replies and refusals, and Connected Devices reads the manifest entries
and titles. The desktop app on another paired computer sends the same requests, see
[`manage-desktop-v1`](../manage-desktop-v1/README.md). The rules are in
[the wire contract](../../../../../docs/wire-contract-v1.md#phone-changes-manage).

There are two operations, and both work the same way:

| Operation | Names the row by | Acts on |
| --- | --- | --- |
| `manage.set_this_computer_only` | `credential_id` | a saved key |
| `manage.secret_set_this_computer_only` | `name` | a Fonso's secret |

`this_computer_only: true` keeps the row on the computer the phone sent the request to.
`false` shares it with all the person's computers again. A vault that has both operations
declares the capability `manage-this-computer-only/v1`.

## What the phone sends

- `incarnation` comes from the row the person acted on: a row of `connectors.list` for a
  key, a row of `secrets` in `secret.list` for a secret.
- `items` is that row's `sync.items`, each as `{item_id, version}`, in any order. Send it
  when `this_computer_only` is `true` and the row has `sync`. Leave it out when the row has
  no `sync`, and always when `this_computer_only` is `false`.

The person is always asked once on the phone, in both directions and at every safety
level. The success reply is `{"this_computer_only": true}` or `false`.

If a reply gets lost, send the same request again. When the row already has the value, the
vault answers success without asking and changes nothing.

## What `samples.json` holds

- `capability`: the capability's name.
- `manifest`: the manifest entry (`name`, `description`, `kind`) and the `title` of each
  operation.
- `ops`: for each operation a `success` map and a `refusals` map. Each case has `given`
  (the setup in a sentence), `request` (`method` and `params`) and `reply` (`frame` and
  `body`). If the vault asked the person, `confirm` is the one `operator.confirm` request
  that it sent, with its `summary`.

### Successes

| Case | What it shows |
| --- | --- |
| `set.copies_elsewhere` | Another computer saved the row and this one has a copy. The row stays here and the other computers delete theirs, and the question says so. |
| `set.other_values_elsewhere` | Other computers have different values under this name. They keep them, so the question says that instead of "delete". |
| `set.never_synced` | No other computer has the row, so there are no `items` and the question names only this computer. |
| `set.sync_off` | `secrets_sync` is off on this computer. Keeping works all the same. The other computers delete their copies once sync is on again. |
| `set.already_set` | The first case's request again. It has no `confirm`: nobody is asked. |
| `clear` | The row is shared with all the person's computers again. |
| `clear.already_shared` | The row is shared already, so nobody is asked. |

### Refusals

| Case | Code | When |
| --- | --- | --- |
| `invalid_params.items_when_clearing` | `invalid_params` | `items` with `this_computer_only: false` |
| `invalid_params.items` | `invalid_params` | the row is synced and `items` is missing |
| `not_found.target` | `not_found` | this computer has no such row |
| `reviewed_set.stale` | `not_found` | `items` isn't the row's current set. Read the list again. |
| `row_changed` | `row_changed` | the row was replaced since the phone read it |
| `statement_outdated` | `statement_outdated` | the row had no `sync` when the phone read it, and got one while the question was open. Read the list again. |
| `sync_conflict_unresolved` | `sync_conflict_unresolved` | this computer also looks after another value of the name, taken over from a computer that was removed. Leaving sync would delete that value everywhere, so the person chooses one first. |
| `sync_update_needed` | `sync_update_needed` | a newer CortexKit on another computer changed the row in a way that this one can't read |
| `this_computer_only_not_applicable` | `this_computer_only_not_applicable` | sync never shares such a row: a sign-in made in the browser, or a secret for a program on this computer |
| `manage_home_elsewhere` | `manage_home_elsewhere` | keys only: the id is a copy of a sign-in made on another computer. That sign-in can't be kept on one computer either. |
| `approval_declined` | `approval_declined` | the person said no |
| `approval_unavailable` | `approval_unavailable` | nobody answered in time |
| `store_error` | `store_error` | the confirmation service refused the vault's question |
| `sync_not_ready` | `sync_not_ready` | sharing while sync is off on this computer. `reason` and `message` say which setting is off. Keeping never gets this. |
| `not_found.caller` | `not_found` | the caller is the vault of a paired computer, not a phone or a desktop app |
| `pairing_unavailable`, `phone_not_registered`, `phone_not_attested` | as named | the phone's pairing can't be read, is missing, or its app isn't a released build |

These two operations never answer `this_computer_only_synced` or `this_computer_only_busy`,
so there are no samples of those two refusals.

## Values

All names, ids and values are made up. A fresh vault draws a row's `incarnation` at random,
so it is recorded as `<incarnation>`; `00000000000000000000000000000000` is one that no row
has. In `sync_conflict_unresolved`, `<item_id:own>` and `<item_id:taken-over>` stand for
the ids that this vault drew for its own two items. This computer is named "Work MacBook",
as in [`manage-phone-v1`](../manage-phone-v1/README.md); without a name the question says
"the computer it was sent to". No file holds a secret value.

A test compares the samples with what the handler answers now and checks `SHA256SUMS`,
which covers this file too. Make both files again from the handler, never by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib \
  this_computer_only_phone_samples_are_producer_generated_and_pinned
```
