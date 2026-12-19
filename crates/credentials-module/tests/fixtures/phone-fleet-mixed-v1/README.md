# Phone samples: a partly switched fleet, v1

`cases.json` records what the phone reads, on each computer, to decide where to send a
change while one computer has switched to fleet permissions and another has not. Every
reply comes from the daemon's real handlers: phone calls go through
`AdminSurface::serve_phone`, the call the daemon's phone-route dispatch makes, with a
Connected Devices stand-in answering `callosum.paired_devices_read`; the switch attempts
go through the local operator's signed admin route (`admin.op`). Each phone reply is the
route's `result` envelope. All identities are synthetic and no sample carries a secret
value.

## The rig

`rig` in `cases.json` names every identity.

- `desk` (`fed-computer:de5c…0001`) holds the secrets: its secrets home is `self`, and it
  stores `deploy-key`.
- `laptop` (`fed-computer:1a97…0002`) has the desk as its secrets home.
- `studio` (`fed-computer:57d1…0003`) is a third paired computer. It has no vault in the
  rig; it appears only as the computer of a grant the desk keeps a copy of.
- The phone (`9407e…0004`, a production build) is paired to both vaults. It registered its
  keys on the desk; the laptop takes them only after its own switch.

Each case is a list of `steps`, in the order they ran. A step names its `vault`, its
`route` (`phone` or `admin`), the `request` and the `reply`. An `admin` step also records
the `frame` type; its request records the signed op's body, not its one-time MAC.

On each vault the phone reads three things: `secret.home`, `secret.list`, and the first
call of a delete, `secret.delete` with `{"name": "deploy-key"}`. The delete's statement
request is where the two modes differ for a change: a computer serves it only when the
change may be made there.

The switched state is written by `credentials_core::test_support::secret_page::switched`,
as in `../secrets-page-fleet-v1`, because a real switch start needs every other paired
computer's sync to be current and readiness reports this rig does not run. The catch-up
receipt that completes the desk's catch-up goes through the store's real
`fleet_records_caught_up`. The copies of grants on other computers are written by
`keep_inert_copy`.

## Cases

| Case | What it shows | Operations | Vaults |
| --- | --- | --- | --- |
| `1_laptop_first_refused` | The other order: the laptop's switch is refused with `home_not_switched` naming the desk, because the laptop has not seen the desk report `fleet`. Nothing changed: the desk answers as the forwarded home (`home: true` with its member id, no `mode`), the laptop names the desk, and its list and delete statement are refused with `secret_home_elsewhere`. | `admin.secret_switch_start`, then `secret.home`, `secret.list`, `secret.delete` | laptop, then desk and laptop |
| `2_desk_switched_catch_up_pending` | The desk has switched but its catch-up is pending: `secret.home` gives the fleet form (`home: true`, `home_member_id: null`, `mode: "fleet"`); the list has `mode` and `catch_up.complete: false` and lists no fleet grant or copy, though the desk keeps copies for the laptop and the studio; the delete statement is served. The laptop still answers as before. | `secret.home`, `secret.list`, `secret.delete` | desk, laptop |
| `3_desk_switched_laptop_forwarded` | The desk's catch-up is complete: its list shows `catch_up.complete: true` and `other_computers` with the copies for the laptop and the studio (`unconfirmed`, since no computer answers the grant-state request in this rig). The laptop, still forwarded, names the desk and refuses the list and the delete; its switch is still refused with `home_not_switched`, because its sync status has not reported the desk's mode. | `secret.home`, `secret.list`, `secret.delete`, `admin.secret_switch_start` | desk, laptop |
| `4_studio_unpaired` | Connected Devices no longer lists the studio on either vault. Every reply is the same as in case 3: the desk still lists the studio's copy as `unconfirmed`, and the laptop's replies do not mention the studio. | `secret.home`, `secret.list`, `secret.delete` | desk, laptop |
| `5_laptop_switched_after_unpair` | The laptop switches after the unpairing (the secret sync has copied `deploy-key` to it, and the phone registers its keys there). The laptop gives the fleet `secret.home`, lists its own secret with no copies, and serves the delete statement in its own name. The desk's replies are unchanged and still list the studio's copy. | `secret.home`, `secret.list`, `secret.delete` | laptop, desk |

## Values replaced by placeholders

The vault draws delete request ids at random. Each one is replaced by a placeholder that
keeps the id's time part (the fixed clock sets it) and ends in a counter, for example
`01KCPWTZ000000000000000001`, inside each statement as well. Statements are encoded again
exactly as the vault encodes them (serde_json over the decoded value). A request the same
vault had already issued for the same statement is reused, so it keeps its placeholder.

## Regenerating

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_PHONE_FLEET_MIXED_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support phone_fleet_mixed_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.
