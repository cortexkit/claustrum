# Grant payload and rendering: automations and secrets

- `README.md`: this index.
- `valid.json`: accepted `grant-payload/v2` cases with the new row grammar.
- `refusals.json`: rejected payloads, including cases run against the published
  `cingulate-grant` 0.2.0 decoder.
- `SHA256SUMS`: SHA-256 pins for the three files above.

Each case has `case`, `payload_utf8` (exact RFC 8785 bytes as a JSON string), and
`record` (`id`, `issuer`, `computers`, `payload_digest`, `issued_at_ms`). These are
direct library vectors, not handler replies framed as `{"result":…}`. Each valid
case has `renders`: entries with `mode`, `names`, and `card_jcs` (the exact rendered
card as a canonical JSON string). `known` and `empty` exercise names and fallback
names; `same_computer_name` exercises two distinct machines with the same name.
Each negative case has `decoder` and `refusal` (`code`, `field`) instead of `renders`.

The render keeps `holder.id`, `holder.name` and `holder.name_source`. A flow
adds `holder.flow` with `machine_id`, `computer` (`name`, `name_source`), `flow_id`,
`install_id`, `version`, and `code_hash_short`. A secret, and a credential held
by an automation, adds `subject.destination` and `subject.destination_line`; a local-program destination also adds
`subject.destination_computer` (`name`, `name_source`). Where present, `methods`
is on the row, not inside `subject.destination.use`. The upgrade retains
`replaces` on the payload and card.

## Changes since the `grant-secrets-v1` tag

- `valid.json` records `destination_computer` in the local-program renderings
  and adds a case where the destination machine appears only in the destination,
  not in `computers` or on a flow holder.
- `refusals.json` adds invalid local-program target counts, ordering, duplicates,
  usernames and an extra target member to pin the vault's target rules.
- `SHA256SUMS` records the new vector and README digests.

## Changes since the `grant-secrets-v1.1` tag

- Agent-held secrets sign and render `holder.workers`. The samples show both
  head-only and head-and-workers coverage, with distinct row keys. The explicit
  head-only case can expire; the head-and-workers case has no expiry.
- Refusals cover a missing or non-boolean `workers`, its use outside agent-held
  secret rows, overlapping coverage, and worker coverage on a grant that
  expires. The 0.2.0 decoder refuses the new `holder.workers` member.
- `SHA256SUMS` records the new vector and README digests.

## Changes since the `grant-secrets-v1.2` tag

- Automation-held credential rows sign a required `subject.destination`
  (`agent_api_key`: `api.appstoreconnect.apple.com`, path prefix `/v1`,
  location `authorization_bearer`) in `flow-saved-token-key`,
  `flow-key-escaping` and `flow-with-groups`. Their cards render
  `subject.destination` and `subject.destination_line` (“Sent only to
  api.appstoreconnect.apple.com/v1”) and keep the credential's name. Row keys
  are unchanged.
- `refusals.json` adds a credential without `destination`, a `site_login`
  destination on a credential, a credential destination with `machine_id`, an
  invalid credential rule, and a destination on a credential held by a
  computer. `destination-on-non-secret` now puts the destination on a
  `connection` subject, because an automation's credential accepts one. The
  credential cases now carry the destination. Cases run against the current
  decoder name it `0.4.0`.
- `SHA256SUMS` records the new vector and README digests.

Regenerate with `cargo run -p cingulate-vectors --example generate_grant_payload_v2_vectors --locked`.
Pass `-- --check` to compare with the committed bytes without writing files.
