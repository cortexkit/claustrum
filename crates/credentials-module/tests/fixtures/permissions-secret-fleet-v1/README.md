# Permissions secret fleet v1 producer samples

`cases.json` records `permissions.list` and `permissions.revoke` request and reply
bodies from the vault's real route dispatcher, on a vault that has switched to fleet
permissions. Approvals (Cingulate) reads these rows for its Permissions page. Beside the
fleet rows, the listing shows this computer's local-program permissions for `sudo` and
SSH signing. All identities are synthetic, and no sample carries a secret value.

The vault is computer `0000000000000000000000000000000a` in fleet
`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`. It holds one API key, `search-key`, for
`api.search.test/v1`, and three accepted fleet secret grants for that computer:

- a permanent permission for agent `agent_example_a` alone (`workers: false`);
- a permanent permission for the same agent and its workers (`workers: true`);
- a permission for version 3 of the installed flow `flow_web_index`, limited to `GET`.

It also holds a local program secret, `sudo`, for running sudo as `root`, and an SSH key,
`signing:local-use-vector` (fingerprint
`SHA256:ACp7het+5at0PuMIyNhhqe8OXAJ9oehORSHEyzwQYcg`), enrolled to sign logins to
`alice@127.0.0.1` port 22. The same agent's head scope `head-scope` has a `once`
permission for each, granted the way a fleet vault grants a local program: the use files
a local-only card, Approvals files it as `sudo-card` or `ssh-card`, and the phone answers
`allow` with a signed `once` envelope. These rows keep the local secret-grant row shape
(`local_sudo` and `local_ssh_sign` scopes, `expires_at_ms`, `card_ref`, no `fleet`).

A fleet vault grants a local program only `once`. Its SSH card offers `once` alone, and
it never uses a `session` or `hour` grant for a local program, so no such row is
recorded. `permissions.list` reads the wall clock and lists a `once` permission only
until it expires, ten minutes after the answer. The local permissions are therefore
answered at a fixed time in 2100 (`granted_at_ms` 4102444801000).

| Case | What it shows |
| --- | --- |
| `list` | The local rows come first, sorted by id, then one `fleet:` row per row key, sorted by id. The head-only and with-workers grants of the same secret are two rows with two ids. The flow row has no `agent_id` and carries `methods`. |
| `list_agent` | `permissions.list {agent_id}` returns both local rows and both agent rows, and no flow row. |
| `revoke` | `permissions.revoke` with the head-only row's `fleet:` id returns `revoked`. |
| `revoke_repeated` | The same id again returns `not_found`. |
| `revoke_local` | `permissions.revoke` with the sudo row's id returns `revoked`. A local permission is removed here and sends no fleet record. |
| `list_after_revoke` | The head-only and sudo rows are gone; the SSH, with-workers and flow rows remain. |

The test fixes record ids, grant ids, preparation, answer and delivery times, so every
recording has the same bytes. The revoke's own record waits for this computer's id and is
not part of any reply.

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support permissions_secret_fleet_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.

`forwarded_permissions_replies_stay_as_the_vendored_vectors_pin_them`, in the same file,
pins that a vault still forwarding secret requests lists the same bytes with or without
accepted fleet secret grants. It also checks that its `permissions.revoke` replies match
the vendored `tests/vectors/permissions-v1` revoke vectors byte for byte.
