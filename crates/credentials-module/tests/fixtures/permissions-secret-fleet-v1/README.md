# Permissions secret fleet v1 producer samples

`cases.json` records `permissions.list` and `permissions.revoke` request and reply
bodies from the vault's real route dispatcher, on a vault that has switched to fleet
permissions. Approvals (Cingulate) reads these rows for its Permissions page. All
identities are synthetic, and no sample carries a secret value.

The vault is computer `0000000000000000000000000000000a` in fleet
`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`. It holds one API key, `search-key`, for
`api.search.test/v1`, and three accepted fleet secret grants for that computer:

- a permanent permission for agent `agent_example_a` alone (`workers: false`);
- a permanent permission for the same agent and its workers (`workers: true`);
- a permission for version 3 of the installed flow `flow_web_index`, limited to `GET`.

| Case | What it shows |
| --- | --- |
| `list` | One `fleet:` row per row key, sorted by id. The head-only and with-workers grants of the same secret are two rows with two ids. The flow row has no `agent_id` and carries `methods`. |
| `list_agent` | `permissions.list {agent_id}` returns both agent rows and no flow row. |
| `revoke` | `permissions.revoke` with the head-only row's `fleet:` id returns `revoked`. |
| `revoke_repeated` | The same id again returns `not_found`. |
| `list_after_revoke` | The head-only row is gone; the with-workers and flow rows remain. |

The test fixes record ids, preparation time and delivery time, so every recording has
the same bytes. The revoke's own record waits for this computer's id and is not part of
any reply.

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support permissions_secret_fleet_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.

`forwarded_permissions_replies_stay_as_the_vendored_vectors_pin_them`, in the same file,
pins that a vault still forwarding secret requests lists the same bytes with or without
accepted fleet secret grants. It also checks that its `permissions.revoke` replies match
the vendored `tests/vectors/permissions-v1` revoke vectors byte for byte.
