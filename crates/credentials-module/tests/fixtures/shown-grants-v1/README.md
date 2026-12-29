# Shown secret permissions (synthetic replay)

`routes.json` records permissions that Studio reports for a CortexKit agent (Fonso),
a website sign-in and an installed automation. Studio's machine ID differs from its pairing fingerprint.
This vault does not recognize the signing device. It lists these reports separately in
`shown_grants`, even when a local key has the same name as Studio's `deploy-key`.
The recording replaces the random `incarnation` of the local key with a fixed test ID.
That field identifies the saved entry, not the key material.

Both `applied` and `applied_overridden` on Studio produce `state: "live"` in a report.
Neither proves that access still works on Studio. Neither grants access here.
An empty list does not prove that no other computer has access.

Replay `fleet.record_shown` as local Connected Devices with the supplied
container. Serve the matching `status` rows to `callosum.fleet_record_status` as
`{"records":[...]}`, and the Studio roster to `callosum.peer_keys_read`. The
phone and trusted Desktop list send `secret.list` with `{}`. For the operator
list, obtain a fresh `admin.challenge` and authenticate the exact `op_body`
in `admin.op`; the sample deliberately omits nonce, MAC and vault identity.
The operator's unavailable-evidence page omits `shown_grants`.

For revocation, send the phone body to `secret.revoke_grant`; the Desktop sends
the v2 operation body in `operator.op`. A plain grant ID cannot select a reported
permission. Use the complete `shown` object from the example request. `not_found`
and the recorded transient errors mean this attempt started no removal.
Success means removal has started, not that Studio has stopped allowing access.
`record_fields` preserves the full fleet cancellation selector sent by the outbox;
each actual submission also has a freshly minted `id` and `issued_at_ms`.

The offline example leaves Studio paired. Even after the signed revoke returns to
the listing vault, Studio still serves the grant. `offline_page` and `restarted_page`
show the pending revocations with their synthetic `removing_since_ms`; the second
page has neither the original offers nor a successful status lookup. Studio then
receives the signed revoke and reports it as applied; `confirmed_page` omits those
rows. A row's disappearance does not prove that the target stopped serving.
`incomplete_kept_revocations` has `shown_grants_incomplete: true` next to a normal
checked grant, as returned when the kept display projection cannot be read.
Separately, when the signer is paired, send the same bytes via ordinary
`fleet.record_deliver` to see the checked copy take the place of the shown row.

`terminal.json` records the same terminal wording pinned by the CLI tests,
including the two actions for the same key and holder, and a pending revocation's
waiting label and press date. Both `ck auth secret list`
and `ck auth secret grants` have one pasteable reference; the removing row has
none. Use the full reference in `ck auth secret revoke --grant-id <reference>` for a
shown permission. There is no last-use claim and no offline fallback.

Replay and verify with:

```sh
cargo test --locked -p claustrum-daemon --features credentials-core/test-support fleet_guard_shown_full_routes_and_fresh_operator_page
cargo test --locked -p credentials-module --features test-support --test federation shown_grants
cargo test --locked -p credentials-module --features test-support --test cli_admin secret_fleet_listing_cli
```

For intentional sample updates, run the daemon test first with
`CK_EMIT_SECRET_VECTORS=1`, then the federation test filtered to
`shown_grants_samples_pin_the_route_and_terminal_bytes` with the same variable to
regenerate `SHA256SUMS`. Every identity and key in these examples is a test fixture.
