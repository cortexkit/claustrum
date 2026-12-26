# A second recovery key beside the one of the other computers (v1)

This computer has no recovery key, and the person's other computers agree on one.
`samples.json` holds two calls of Alfonso Desktop and the vault's replies:

- `prepare`: the reply of `recovery.key_create_prepare` names the other computers' key in
  `fleet_recovery_key_id`. The member is absent if there is none, if the computers differ, or if
  the vault doesn't know yet. `recovery_key_id` is the key just made, always another one.
- `status_after_it`: `recovery.status` right after it names the same key.

An app that then uses the other computers' key can leave the prepared one alone: nothing is
stored before `recovery.key_create_confirm`, and it ends by itself after 10 minutes.

`request_id`, `recovery_key_id`, `words` and the times are replaced. Make the file again with the
vault's code:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib a_missing_key_points_to_the_key_of_the_other_computers
```
