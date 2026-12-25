# Phone samples: changes to a synced secret name, v1

`cases.json` records the phone's changes to a synced secret name and every refusal the
phone can get for them. Every reply comes from the daemon's real handlers: phone calls go
through `AdminSurface::serve_phone`, the call the daemon's phone-route dispatch makes, with
a Connected Devices stand-in answering `callosum.paired_devices_read`. Each reply is the
route's `result` envelope. All identities are synthetic and no sample carries a secret
value.

## Which phone operations change a synced name

The phone route has one: `secret.delete`. It runs in two calls. `{"name": …}` asks for a
statement; for a synced name the vault issues `ck-secret-delete-statement/v2`, whose
`items` are the versions the person reviews (`item_id` and `version` of each), with
`all_computers: true`. The phone then sends the envelope over that statement
(`envelope_b64url`), signed with the key it registered on this vault
(`signature_b64url`).

No phone-route operation replaces a synced secret's value. `secret.deposit` and
`key.deposit` add new entries only: a name that already exists is refused (`name_exists`
for a secret, `exists` for a key). There is no paired-phone list on the phone route
either; before a delete the phone reads `secret.list`, which each case records first. A
synced secret's row there carries `sync` with the live versions, and `sync_conflict` while
two computers have different values, just as on the desktop. A delete doesn't send that
set: its reviewed set is the one inside the delete statement. The phone sends `sync.items`
back only to keep a secret on one computer
([`manage-this-computer-only-v1`](../manage-this-computer-only-v1/README.md)).

## The rig

`rig` in `cases.json` names every identity. Each case runs on a fresh vault, `desk`
(`fed-computer:de5c…0001`), which holds its own secrets, has switched to fleet permissions
(written by `credentials_core::test_support::secret_page::switched`, catch-up complete),
and has the phone's keys registered. The laptop (`1a97…0002`) and the studio (`57d1…0003`)
publish versions of `team-key` through verified sync lists the desk applies, as its sync
reader would; the first list the desk applies gives it its Computer Box ID
(`de5c…00bb`).

Each case is a list of `steps`, in the order they ran, each with its `vault`, `route`,
`request` and `reply`.

## Cases

| Case | What it shows | Steps |
| --- | --- | --- |
| `delete_granted` | One synced version, from the laptop. The statement is v2 with `items` `[{laptop's item, version 1}]`; the signed answer is `granted`, and the list afterwards is empty. | `secret.list`, `secret.delete` (statement), `secret.delete` (envelope), `secret.list` |
| `delete_refused_stale_set` | The laptop publishes version 2 between the statement and the answer, so the reviewed set is stale: the answer is refused with `not_found` and nothing is deleted. A new statement request names version 2. | `secret.list`, `secret.delete` ×3 |
| `delete_refused_statement_outdated` | The name was stored here before the desk knew its Computer Box ID, so its statement was the set-less `ck-secret-delete-statement/v1`. Once the desk learns its box the name is synced, and the answer to the v1 statement is refused with `statement_outdated` and its fixed message. A new statement request is v2 over this vault's own item. | `secret.list`, `secret.delete` ×3 |
| `delete_refused_two_versions` | The laptop and the studio published different values and none has been chosen. The statement request itself is refused with `sync_conflict_unresolved`: no statement is issued, so there is nothing for the phone to sign. | `secret.list`, `secret.delete` (statement request) |
| `delete_granted_identical_copies` | The laptop and the studio published the same value. The statement names both versions; the signed answer is `granted`, and the list afterwards is empty. | `secret.list`, `secret.delete` (statement), `secret.delete` (envelope), `secret.list` |

No case records a conflict that appears between the statement and its answer. A computer
cannot change a value without publishing a new version (a changed value at the same
version is rejected), and a new version makes the reviewed set stale, so the answer is
`not_found` as in `delete_refused_stale_set`. The answer still refuses a matching set
with different values with `sync_conflict_unresolved`, for a statement issued by an
earlier vault build.

## Values replaced by placeholders

The vault draws request ids, secret incarnations and its own sync item ids at random. Each
is replaced by a placeholder: a request id keeps its time part (the fixed clock sets it)
and ends in a counter, for example `01KCPWTZ000000000000000002`; an incarnation or item id
becomes a 32-digit hex counter, for example `00000000000000000000000000000001`. The item
ids the laptop and the studio publish are fixed and kept.

The replacement reaches inside every statement and envelope. Statements and envelopes are
encoded again exactly as the vault and the phone encode them (serde_json over the decoded
value), each envelope's `statement_sha256` is the SHA-256 of the rewritten statement, and
each `signature_b64url` is the phone key's signature over the rewritten envelope. The
phone's key is test-only: P-256 with every private key byte `0x1f`.

## Regenerating

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_PHONE_SYNCED_CHANGE_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support phone_synced_change_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.
