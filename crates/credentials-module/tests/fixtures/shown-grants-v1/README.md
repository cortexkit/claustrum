# Shown secret permissions (synthetic replay)

Studio has a different machine ID and pairing fingerprint. `routes.json` records
the vault's replies for device, website sign-in, and installed-flow offers. The
local `deploy-key` has the same name as Studio's key. Only the checked page and
the local inventory speak for this vault; `shown_grants` contains Studio's report
of applying these permissions, with an unknown signer here. Both applying
states are represented. Absence of rows does not show that nobody else has access.
The recording normalizes the randomly minted local key incarnation.

Replay `fleet.record_shown` as local Connected Devices with the supplied
container. Serve the matching `status` rows to `callosum.fleet_record_status` as
`{"records":[...]}`, and the Studio roster to `callosum.peer_keys_read`. The
phone and trusted Desktop list send `secret.list` with `{}`. For the operator
list, obtain a fresh `admin.challenge` and authenticate the exact `op_body`
in `admin.op`; the sample deliberately omits nonce, MAC and vault identity.
The operator's unavailable-evidence page omits `shown_grants`.

For revocation, send the phone body to `secret.revoke_grant`; the Desktop sends
the v2 operation body in `operator.op`. The plain grant ID examples remain
separate. `not_found` and the transient errors mean removal did not start.
A success means the vault started removal, not that Studio stopped serving.
`record_fields` preserves the full fleet cancellation selector sent by the outbox;
each actual submission also has a freshly minted `id` and `issued_at_ms`.

The offline example leaves Studio paired and its status applied, but its checked
revoke suppresses the row, including after a restart and replay of the same
offer. A row's disappearance does not prove that the target stopped serving.
Separately, when the signer is paired, send the same bytes via ordinary
`fleet.record_deliver` to see the checked copy take the place of the shown row.

`terminal.json` records the same terminal wording pinned by the CLI tests,
including the two actions for the same key and holder. Both `ck auth secret list`
and `ck auth secret grants` have one pasteable reference; the removing row has
none. Only that full reference goes in `ck auth secret revoke --grant-id` for a
shown permission. There is no last-use claim and no offline fallback.

Replay and verify with:

```sh
cargo test --locked -p claustrum-daemon --features credentials-core/test-support fleet_guard_shown_full_routes_and_fresh_operator_page
cargo test --locked -p credentials-module --features test-support --test federation shown_grants
cargo test --locked -p credentials-module --features test-support --test cli_admin both_secret_list_commands_print_remote_reports_and_only_one_revocation_reference
```

For intentional sample updates, run the daemon test first with
`CK_EMIT_SECRET_VECTORS=1`, then the federation test filtered to
`shown_grants_samples_pin_the_route_and_terminal_bytes` with the same variable to
regenerate `SHA256SUMS`. Every identity and key in these examples is a test fixture.
