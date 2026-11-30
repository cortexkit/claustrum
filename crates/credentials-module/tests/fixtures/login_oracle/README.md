# Legacy login oracle

`inputs.json` contains the reference wall time, two public fixture keys, and
the inputs for six offline `ck auth login` runs. The provider replies use
inert synthetic values, including unsigned JWT-shaped strings. No provider
account is needed. The CLI still constructs the requests, parses replies,
builds the records, and commits them to a real vault. The browser case shows
an authorization URL and pastes a callback with the CLI's actual generated
state. The recorded transport does not open a socket.

`expected.json` was captured from the legacy CLI at the base revision in
`inputs.json`, with only clock and transport injection added. Keep this file
when changing the login implementation: generating new results from the
implementation under test would discard the comparison to the legacy CLI.
The cases are keyed by name, each with a decrypted `record`, separate
`metadata` (categories and provider ids), and the ordered `audit` projection.
The records keep the production token URLs. The test compares whole values
without putting credential material into a failure message.

## Time sources

- The browser exchange timestamp and both device drivers' token-expiry time
  use the injected wall clock. The CLI's device polling and listener still
  use real monotonic time; none of the captured replies requires relative
  token expiry or tied-to-the-calendar provider state.
- Meta's `login_record` calls `mint_key`, which samples wall time for a
  relative expiry or freshness fallback. The recorded key has a JWT `exp`,
  so that read has no effect on the oracle. The Meta expiry itself is compared.
- `GithubCopilotAdapter::refresh` derives expiry from the provider's absolute
  `expires_at` without reading a clock. API-key records do not read wall time.
- The OpenAI JWT plan and the Anthropic profile plan call
  `DetectedPlan::observed`, which stamps `observed_at_ms` from real wall time.
  The snapshot omits that timestamp and the derived
  `detected_plan_tier_observed_at_ms`; the tier and raw plan name remain.
  The OpenAI form exchange is used for the browser case because the legacy
  Anthropic JSON exchange needs an `expires_in` value.
- Store creation and update timestamps and audit timestamps are not part of
  the projection. The audit chain is verified on each captured vault, but
  its MACs are not compared. The vault's sealing nonces are not read by the test.
