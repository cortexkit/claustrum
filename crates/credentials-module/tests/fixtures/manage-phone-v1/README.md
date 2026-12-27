# Phone vault management samples (v1)

These samples record every `manage.*` operation from the real phone-route
handler. The phone app reads the requests, replies, refusals and the confirmation
the phone is asked. Connected Devices reads the manifest entries and titles. The desktop
app on another paired computer sends the same requests; what differs for it is in
[`manage-desktop-v1`](../manage-desktop-v1/README.md).

This is version 1.3 of the set. The previous tag is `manage-phone-v1.2`. Only words changed
since then, and only for `manage.revoke_grant`: its title and description in `manifest` and
the `summary` of its confirmations say "Revoke" where they said "Remove".

`manage-phone-v1.2` differs from `manage-phone-v1.1` in these places:
`manage.set_charge_basis` never asks the phone; `sync_not_ready` says which setting is off,
and only a change that travels by sync gets it; the titles and descriptions in `manifest` no
longer say "phone", because a paired desktop app can now be meant; `routes` has the answers
for a `fed-app:` route, which is now served, and for a `fed-computer:` route; and
`not_found.caller` is a `fed-computer:` caller.

The vault answers each `manage.*` request with a `Response` frame. `cases.json`
holds:

- `manifest`: each operation's manifest entry (`name`, `description`, `kind`)
  and the `title` shown when a person chooses a device's operations.
- `routes`: the whole frame the daemon's route dispatcher sends for
  `manage.logout` on four routes. Desktop's own route and a `fed-computer:` route
  get the uniform `not_found`. A production phone route and a paired desktop app's
  `fed-app:` route get `pairing_unavailable` on a daemon with no Callosum client.
- `connectors_list`: the `connectors.list` request (`{}`) the phone sends on its
  production route and the whole frame the daemon's route dispatcher sends
  back, from one fixture vault built like the ones the `ops` cases use. Its
  rows hold the fixture key `apikey:openai:manage-fixture`, marked
  this-computer-only so sync never shares it (its row has no `sync`), with the
  `plus` plan, which the vault prices (`charge_basis` `subscription_included`
  from `plan`), and one permission for `plexus`;
  `apikey:anthropic:manage-unpriced` with the
  `max` plan, which the vault can't price, so the row has no `charge_basis`
  (`connectors.list` omits the charge basis when it is unknown); two login
  copies held on other computers, each with `home_computer`:
  `oauth:anthropic:manage-imac` on the `aaaa…` computer and
  `oauth:anthropic:manage-copy` on `fed-computer:0123456789abcdef0123456789abcdef`,
  which is on no list the phone reads; `antigravity:google:manage-condition`,
  an Antigravity sign-in under its real catalog id, so its row carries the
  same `name` and `fusiform_provider_id` (`google`) a live Antigravity row
  does, with the reported problem `provider_verification_required`; the fixture
  vault's `apikey:dead`, which is in `needs_reauth` (`key_refused`);
  `apikey:openai:manage-synced`, which sync brings from the `dddd…` computer in
  one version, so its row has `sync` with one item and no same-name choice
  (its `groups` is `["custom"]`, the category sync carries with it);
  and the sync fixture's `apikey:sync-listing` with its two same-name
  candidates.
  Every row the producer seeds has a `name` other than its id. Only the three
  rows it takes from shared fixtures, `apikey:active`, `apikey:dead` and
  `apikey:sync-listing`, match no catalog entry, so their `name` falls back
  to the id; the phone must handle such rows.
  Every time the vault stamps while the fixture is built (a row's
  `added_at_ms`, a problem's `since_ms`, and when this computer saved a version
  for sync) is set to `1704067200000` (1 Jan 2024); the sync fixture's other
  computers keep their own times. On this phone route every row also carries
  `permission_labels`: one `{id, label}` for each id in `permissions`, in the
  same order, labelled as the confirmation names a removed permission's holder
  (below). The samples have no catalog names, so the `plexus` permission is
  labelled `plexus`. Other routes' rows don't carry it.
- `ops`: for each of the eight operations, a `success` map and a `refusals`
  map. Each case holds `given` (a one-line description of the setup), the
  `request` (`method` and `params`), and the `reply` (`frame` and `body`). A
  case where the vault asked the phone also holds `confirm`: the one
  `operator.confirm` request the vault sent, with its `summary`, `kind`,
  `operation` and the phone route's `route_channel` and `route_epoch`.

The phone sends `items` exactly when the listing row it acts on carries a
`sync` member, copying `sync.items` as `{item_id, version}`. The samples
follow that rule: every plain case acts on the this-computer-only fixture key,
whose row has no `sync`, and sends no `items`; every `success.synced` case
acts on `apikey:openai:manage-synced` and sends its listed item; every
`reviewed_set.conflict` case acts on the sync fixture's `apikey:sync-listing`
and sends both its listed items. Two kinds of refusal break the rule, on
purpose: `invalid_params.items`, and `reviewed_set.stale`, which sends the
version `apikey:sync-listing` had before sync replaced it on that case's own
vault. The test checks every other recorded request that names a credential:
`items` is sent exactly when the row has `sync`, and is then the row's
`sync.items` as `{item_id, version}`, in any order.

The phone is `fed-phone:11111111111111111111111111111111`. The vault's own
`fed-computer:` id comes from the `self` key in Callosum's pairing roster. All
ids and values are synthetic. A fresh vault draws row incarnations at random,
so every real incarnation is recorded as `<incarnation>`. For the same reason the
`connectors.list` `version`, a digest over rows that hold incarnations, is
recorded as `<version>`, and each sync item id the vault draws for its own rows
as `<item_id>`.
`00000000000000000000000000000000` is an incarnation no row has. No secret
value, key payload or token appears in any request, reply or summary.

A summary names things the way the Sign-ins & keys page does and never shows
a member id, a `cg_` id or a wire value such as `subscription_included`. A row
is its `connectors.list` `name` with its `label` in brackets (the fixture key
`apikey:openai:manage-fixture` is "OpenAI (manage-fixture)"), or its id when
nothing else names it (the sync fixture's `apikey:sync-listing`). Computers are
named from Connected Devices' `callosum.computers_read`. The samples are
recorded with this reply, which names this computer "Work MacBook" and the
`aaaa…` computer "Home iMac", and has no name for the `bbbb…` one:

```json
{"self":{"machine_id":"machine-self","fingerprint":"<this computer>","name":"Work MacBook"},
 "computers":[{"machine_id":"machine-a","fingerprint":"aaaa…","name":"Home iMac"},
              {"machine_id":"machine-b","fingerprint":"bbbb…"}]}
```

Without a name, this computer reads "the computer it was sent to" and any
other computer "another computer". A change applies "on all your computers"
when sync carries it or when the login's copies on other computers follow
this computer's row; otherwise it applies on this computer. A same-name
choice names the kept copy by computer and UTC date only (`14 Nov 2023`),
and the replaced copy by computer, or counts the replaced copies when there
are several; it never lists versions. A removed permission is named by its
holder's label: an enrolled consumer's display name, else the module's
display name from the daemon's `catalog.list`. The samples are recorded with
no catalog names, so the module `plexus` reads "plexus access to" the row.

Every summary passes the daemon's own `operator.confirm` rule: 1 to 200
characters, no whitespace at either end, and each character accepted by
`subc_protocol::manifest::is_display_safe_char`. Names are cleaned of
characters that fail it, and a sentence that is too long shortens its names,
never its fixed words; each cut name ends in "…".

Refusal names are the refusal code, with a suffix where one code has several
causes:

- `not_found.caller`: the vault of a paired computer (`fed-computer:`), which is
  neither a phone nor a desktop app.
- `pairing_unavailable`: the pairing roster can't be read before the deadline.
- `phone_not_registered`: the phone is absent from the pairing roster.
- `phone_not_attested`: the route's build mark is not `production`.
- `sync_not_ready`: this computer's `secrets_sync` is off, and the change would travel
  by sync. `reason` and `message` say which setting is off. Only deleting a synced key,
  its plan and its charge label, and the choice between two versions get this.
- `invalid_params`: a required field is missing. `invalid_params.items`: a
  synced key without `items`, or `items` on an operation that never takes them.
- `not_found.target`: no row, copy, permission or same-name choice with that id
  on this computer. `manage.revoke_grant` also has `not_found.fleet` (a
  `fleet:` id) and `not_found.revoked` (a permission already removed).
- `manage_home_elsewhere`: the row is a sign-in copy. `error.detail` is
  `{"home_computer":"fed-computer:<32 hex>"}`, the member id of the computer
  holding the sign-in. It never carries `home_computer_name`: Callosum's
  pairing roster has no computer names, so the phone names the computer from
  its own pairings.
- `row_changed`: the row's incarnation differs from the request's.
- `reviewed_set.stale`: the `items` (or `candidates`) name a version that is
  no longer current; the Desktop counterpart's code is `not_found`.
  `reviewed_set.conflict`: two computers saved different values under the
  name and neither is chosen yet (`sync_conflict_unresolved`).
- `approval_declined` (the person declined, with `reason`),
  `approval_unavailable` (the confirmation timed out, with `reason`) and
  `store_error` (the confirmation service refused the vault's request).

No safety level refuses these operations outright. The six prompting
operations (`logout`, `remove`, `reactivate`, `clear_condition`,
`revoke_grant`, `sync_resolve`) ask the phone at every level; their samples are
recorded at Open. `manage.set_plan` and `manage.set_charge_basis` never ask, at any
level. For the second one `success` is recorded at Open and `success.careful` at
Careful. Its other successes are recorded at Careful, in turn on one vault:
`success.metered` sets `metered_api` with no allowance, `success.allowance` sets
`metered_api` with the allowance `{"amount":"10","unit":"usd"}` added, and
`success.cleared` sends `"charge_basis": null`, which drops the person's choice and
its allowance so the catalog's value applies again (as `admin.set_charge_basis` does).
A `success.synced` case acts on a key that sync shares; the
`manage.remove` one asks the phone with a summary saying the key is deleted
from all your computers. The fixture key has no reported
problem, so `manage.clear_condition` replies `"cleared": false`.

The test compares the samples to fresh handler output and checks the
`SHA256SUMS` pin. A second test checks every recorded summary against the
daemon's rule and scans it for member ids, `cg_` ids, charge-basis wire values
and the id of a row that has a name.
Regenerate both files from the handlers, not by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib \
  manage_phone_samples_are_producer_generated_and_pinned
```
