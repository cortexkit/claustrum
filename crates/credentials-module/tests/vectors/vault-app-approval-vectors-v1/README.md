# Paired desktop approval samples

`cases.json` records replies from the vault's route handlers for a Callosum
`reserved:callosum` bind with a `fed-app:` harness and no `peer_build` mark.
Both vault mapping gates are on. All values are synthetic. The test scripts
Callosum's `paired_devices_read`; the included roster bodies are input fixtures,
not recordings from Callosum. SHA-256 is over the raw SEC1 approval public key.

Registration uses both public keys. The `missing` roster has no approval-key
proof. The `different` roster proves the replacement key instead of the initial
key. The mismatched registration, changed-proof access replay, successful key
replacement and its identical retry use `different`. The other cases that reach
Callosum with proof use `matching`, which proves the initial key. The
unregistered-key case runs before the successful registration.

The successful approval answers use the fixed statements included in the sample:

- `access.approve` for an access grant.
- `secret.approve` for one item with a permanent grant.
- `secret.approve` for one item with a one-hour grant.
- `manifest.approve` for a bot repository binding manifest.
- `policy.approve_action` for a broker action.
- `secret.approve` for two secret requests from one flow install, signed together.

After the approval cases, three `secret.phone_keys_register` cases record:

- `replacement_refused_while_stored_key_proven`: a changed deposit key is
  refused with `phone_key_conflict` while the initial approval key is still proven.
- `replace_app_keys_after_proof_moves`: both keys are replaced once the roster
  proves the replacement approval key, returning `replaced`.
- `retry_app_keys_after_replacement`: an identical retry returns `already_stored`.

The one-hour reply carries no expiry; the one-hour bound is in the signed envelope and the stored grant.
Cases with their own `at_ms` reuse the statements and clocks from the phone's
[one-hour secret approval], [manifest binding], [broker action], and
[flow secret approval] samples. Use the per-case `at_ms` instead of the
top-level clock for these requests. The hour and flow samples use separate
vault fixtures because their original request IDs overlap.

[one-hour secret approval]: ../../../../credentials-core/tests/vectors/secret-approval-v1.json
[manifest binding]: ../manifest-binding-v1.json
[broker action]: ../broker-action/cases.json
[flow secret approval]: ../../../../credentials-core/tests/vectors/secret-flow-approval-v1.json

Regenerate with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module
--features credentials-core/test-support app_approval_samples_regenerate_byte_for_byte`.
The same test without the environment variable checks the recordings and their
`SHA256SUMS` byte for byte.
