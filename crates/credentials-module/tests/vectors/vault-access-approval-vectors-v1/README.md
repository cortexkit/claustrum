# vault-access-approval-vectors-v1

Samples for desktop access approvals: `operator.request`,
`operator.request_status` and `access.approve`, plus the plugins list
(`enrollment.list`), the sign-in catalog (`login.providers`) and `login.start` by
login id. The contract is `docs/wire-contract-v1.md`, sections 16a, 20a and 21.

| File | What it is |
|---|---|
| `cases.json` | Recorded from the vault's real handlers. |
| `contract-fixtures.json` | Labelled fixtures, not recordings: the Cingulate replies the vault's stand-in serves. |
| `decoder-only.json` | One synthetic statement no vault mints. |
| `login-providers.gateway.json` | Current `login.providers` reply with the gateway form choices; the original catalog case in `cases.json` is unchanged. |
| `SHA256SUMS` | SHA-256 of the four JSON files. |

These files are written by
`access_approval_samples_tests::vault_access_approval_samples_regenerate_byte_for_byte`
(`crates/credentials-module/src/access_approval_samples_tests.rs`), which fails
when a file differs from what the handlers produce. Never edit them by hand;
regenerate with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum access_approval_samples_tests::vault_access_approval_samples_regenerate_byte_for_byte -- --exact
```

## `cases.json`

- `now_ms`: the vault's clock for the recording, 4000000000000
  (2096-10-02T07:06:40Z). It is fixed so the bytes repeat, and set far in the
  future because the store's enrollment sweeps still read the real clock. A case's
  `at_ms` is the clock when it ran (some cases move it forward to show expiry).
- `phone_fingerprint` and `phone_approval_pub_sec1_hex`: the paired phone and its
  P-256 approval public key (uncompressed SEC1, hex). The key is a fixed test key.
- `statements`: each `ck-vault-access-statement/v1` statement as literal UTF-8,
  unpadded base64url and SHA-256 hex, with the `ck-vault-access-envelope/v1`
  envelope that approved it (same three forms) and, for the phone, the DER
  signature. `grant_with_computer` and `grant_without_computer` are the same grant
  on a vault with and without a member id; `enroll_zero_grants`,
  `enroll_four_grants` and `grant_unusual_strings` (non-ASCII and punctuation in a
  `reserved:<module>` principal name and an exact selector) are edge-case samples.
- `cases`: one entry per call, in the order they ran, with `name`, `method`,
  `route`, `at_ms`, `params`, `frame` (`response` or the transport `error`) and the
  frame's JSON `body` exactly as sent. Routes are `alfonso-desktop` (the stamped
  desktop), `alfonso-desktop (development approvals on)` (the development
  `access.approve` route) and `fed-phone:<fingerprint> (<build>)` (the phone route
  with the paired build it reported). The `unstamped direct` route yields the
  `operator_carrier_required` Error for request, status and approval.
  The phone and development resend cases replay the same approval 10 minutes later.
- `outgoing`: the params the vault sent to Cingulate: `consent.request` for a
  filing, `consent.answers` for the first poll and its continuation,
  `consent.ack` for each committed page, and one `consent.withdraw`.

Two values are replaced after recording, both random and in no signed byte: the
`enrollment_id` in an enrollment approval's `result` (64 zeros) and the
`login.start` `session` (32 zeros). Request ids are fixed per sample through a
test-only seam, so statements, envelopes, digests and signatures are the real
bytes.

An approval dated up to 120,000 ms before its request is accepted, because the approving
device's clock may be behind the vault's. Until v1.1, a case showed such an approval refused.

Case groups, by name prefix:

- `request_*`: every `operator.request` reply: `approval_required` (grant, zero-
  and four-grant enrollments, unusual strings, without a computer), the identical
  resend, the no-card `already_granted` result with and without `declared_covers`,
  and the refusals `request_key_reused`, `access_request_pending`,
  `op_not_requestable` (a `sign` grant and `keep_grants`),
  `principal_not_enrolled`, `enrollment_name_in_use`,
  `enrollment_hold_exhausted`, `secret_home_elsewhere`,
  `remote_setup_incomplete`, `no_approver`, `card_unavailable` and
  `too_many_pending`.
- `approve_*`: `access.approve` on the phone route (allow, identical resend,
  `already_decided`, `phone_not_attested` for simulator and development builds,
  missing signature, `pairing_unavailable`, `phone_not_registered`, every
  `approval_invalid` cause, `expired`, the role refusals), the failed decisions
  (`statement_changed`, `enrollment_name_in_use` and its identical resend,
  `enrollment_name_has_grants`, `principal_not_enrolled`, and an apply refused
  after the request was marked approved), the answer after a decline, and the
  development route (approval, `card_ref`, a phone fingerprint, the role
  refusals).
- `status_*`: `operator.request_status` in each state and for an unknown id.
- `plugins_list`, `login_providers`, `login_start_by_id*`: the plugins list, the
  sign-in catalog, a key sign-in started by id alone, `provider_required` (Google
  OAuth and Snowflake), the uniform `not_found` for an id with no record, and
  `invalid_params` without `replace: true`.

## `contract-fixtures.json`

The replies the vault's stand-in serves for Cingulate, written from Cingulate's
requester contract (`docs/contracts/consent-requester-v1.md` in Cingulate):
`filing_reply`, `allow_record`, `decline_record` (its `answered_choice_id` is the
decline value the vault reads), `tombstone`, `withdraw_result`, the two pages of a
`consent.answers` feed (`answers_partial_page` with `continuation`, then
`answers_final_page`) and `ack_result`. The recording reads them through the real
answers task, so the decline is applied once and the allow record changes nothing.
They are checked against Cingulate's implemented `vault_access` kind before desktop
approval is used.

## `decoder-only.json`

The four-grant statement with its first grant's `selector_kind` changed to
`prefix`, which the contract does not define. No vault mints it. An app must refuse
to draw the card.
