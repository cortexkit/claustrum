# Changing a login from the desktop app on another computer (v1)

A login or key lives on one computer. A person at another computer can change it there:
the Alfonso Desktop they use is itself paired with the computer that holds the row, and
sends the same `manage.*` operations as the phone. These samples show only what differs
from the phone; the requests, replies and other refusals are the ones in
[`manage-phone-v1`](../manage-phone-v1/README.md) and
[`manage-this-computer-only-v1`](../manage-this-computer-only-v1/README.md). The rules are
in [the wire contract](../../../../../docs/wire-contract-v1.md#phone-changes-manage). The
tag for this set is `manage-desktop-v1`. Alfonso Desktop reads it to build its page, and
Connected Devices to carry the requests and the questions.

A vault that serves the desktop app declares the capability `manage-desktop/v1` in
`capabilities.provides`. An older vault answers the desktop app's `manage.*` requests with
`not_found`.

## What differs from the phone

- **Every change asks the person**, also `manage.set_plan` and
  `manage.set_charge_basis`, at every safety level. "Verify it's you" appears on the
  desktop that sent the request. Nothing changes without a `confirmed` answer. Setting the
  same plan, charge setting or “this computer only” mark succeeds without a question.
- **No build mark.** A phone needs `peer_build: "production"` on its route. A desktop has
  none, and the vault doesn't look for one.
- **`secret.list` has what a change of a secret needs.** From this version on, a desktop
  app gets the phone's reply: `sync` and `sync_conflict` on a secret's row, and the sudo
  passwords of other computers in `programs_elsewhere`. Send a row's `sync.items` back as
  `items`. Before `manage-desktop/v1` these members were absent on a desktop's route.
- **Two refusals carry a text for the person**, in `error.message`: `approval_unavailable`
  with `reason` `no_key` or `not_connected`. Other reasons have no `message`.

The phone's names stay in some codes: a desktop that isn't paired gets
`phone_not_registered`, and `phone_access_off` can also mean the desktop.

## What `cases.json` holds

- `capability`: the capability's name.
- `cases`: a list. Each case has `name`, `given` (the setup in a sentence), `route` (who
  asks), `request` (`method` and `params`) and `reply` (`frame` and `body`). If the vault
  asked the person, `confirm` is the one `operator.confirm` request that it sent, with its
  `summary` and the `route_channel` and `route_epoch` of the route that asked.

| Case | What it shows |
| --- | --- |
| `set_plan.phone` | The phone sets a plan without a question. |
| `set_plan.desktop` | The desktop sends the same request and its person is asked. The reply is the same. |
| `set_plan.desktop.already_set` | The desktop's request again. The row has that plan, so nobody is asked. |
| `set_plan.desktop.automatic` | Send `plan_tier: null` without `since_ms` to clear the override and its date. The result is `plan_tier: null`. Read `connectors.list` again for the effective plan, here `{"tier":"pro","source":"detected","name":"Pro"}`. |
| `approval_unavailable.no_key` | This computer has no approval key of that desktop app yet. Nothing changed. |
| `approval_unavailable.not_connected` | Alfonso isn't connected on that desktop, so nobody could be asked. Nothing changed. |
| `not_found.fed_computer` | The vault of a paired computer (`fed-computer:`) sends the same request. It is refused like an unknown name. |
| `logout.desktop` | The desktop signs out of a login whose copies other computers hold. The person is asked, and the login is signed out. |
| `secret_list.desktop` | The desktop reads the Fonsos' secrets. The row has `incarnation` and `sync.items`. |
| `secret_set_this_computer_only.desktop` | The desktop keeps that secret on this computer only and sends both back. The person is asked. |

## Values

All names, ids and values are made up. The desktop app is
`fed-app:22222222222222222222222222222222` and the phone
`fed-phone:11111111111111111111111111111111`. A fresh vault draws a row's `incarnation` at
random, so it is recorded as `<incarnation>`. This computer is named "Work MacBook", as in
`manage-phone-v1`. No file holds a secret value.

A test compares the samples with what the handler answers now and checks `SHA256SUMS`,
which covers this file too. Make the files again from the handler, never by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib \
  manage_desktop_samples_are_producer_generated_and_pinned
```
