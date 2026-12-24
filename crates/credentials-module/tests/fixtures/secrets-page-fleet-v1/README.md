# Secrets page in fleet mode, v1 samples

`cases.json` records request and reply bodies from the daemon's real handlers:
`secret.list` on the phone route (`phone`) and on the trusted Desktop route
(`desktop`), `secret.revoke_grant` on the phone route, and the member-route
`federation.secret_grant_states` request and reply (`member`). Each reply is
the route's `result` envelope. All identities are synthetic, and the stored
state behind each case is written by `credentials_core::test_support::secret_page`
rather than by signed deliveries.

Each `local_use` is stored as a real approval stores it: the helper parses the
request members with the vault's `LocalUse` parser, and the request members are the
ones `credentials-core/tests/vectors/secret-local-use-vectors-v1.2` records. A listing
shows `{program, use, target}`: `sudo` / `sudo_password` with `{user}`, or `ssh` /
`ssh_sign` with `{user, host, port}`. The SSH key is that pack's test-only key, so its
`fingerprint` is the one the pack records, in the vault's `SHA256:` format.
`secrets_page_fleet_samples_list_only_local_uses_the_vault_parses` checks every
recorded `local_use` with the same parser.

| Case | What it shows |
| --- | --- |
| `forwarded` | A vault still in forwarded mode: the existing `secret.list` reply, with no `mode` or other fleet member. |
| `fleet_own_grants` | This computer's grants: an agent head, an agent with workers, an hour grant, a flow grant with methods and a last use, and local `once` and `session` grants on an API key (no `local_use`); a `sudo` `once` grant on a local program secret; and an SSH `session` grant under `ssh_keys` on an enrolled key. `grants` and `flow_grants` stay empty. |
| `copy_live` | A copy on another computer that reported within five minutes that it serves it, with that computer's `sync` member. |
| `copy_unconfirmed` | A copy with no report: `unconfirmed`, never `live`. |
| `copy_removed_revoke`, `copy_removal_pending`, `copy_removed` | `secret.revoke_grant` on another computer's grant; the copy still listed `live`, with `removing: true`, while that computer reports that it serves it; and `removed` once that computer reports it gone. |
| `two_digests` | One grant id in two signed versions: two entries, told apart by `record_digest`. |
| `copy_secret_missing_here` | A copy on a third computer for a secret this computer doesn't have. |
| `catch_up_incomplete` | Before the catch-up completes: `catch_up.complete` is false and no fleet grant or copy is listed. |
| `grant_states` | Another computer asks about two of this computer's records and an unknown one: `live`, `live` and `absent`. |

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRETS_PAGE_FLEET_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support secrets_page_fleet_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.
