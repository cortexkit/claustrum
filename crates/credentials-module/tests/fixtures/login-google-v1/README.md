# Gemini CLI and Antigravity desktop sign-in samples (v1)

These samples come from the vault's desktop login handlers (`login.start`,
`login.watch`, `login.complete`) for `oauth:google` (Gemini CLI) and
`antigravity:google` (Antigravity). The tests stand in for Google's token,
userinfo and Code Assist endpoints with synthetic tokens, project ids and email.
The recorded authorize URLs replace the random `state` with a fixed placeholder;
the loopback redirect is the exact one each Google client is registered for. No
client secret, token or authorization code is recorded.

- `desktop.json`:
  - `login_providers_rows`: the two `login.providers` rows.
  - `gemini.first_sign_in`: start, watch and complete for a first Gemini CLI
    sign-in.
  - `antigravity.first_sign_in`: the same for Antigravity, which also discovers
    the Code Assist project.
  - `antigravity.start_exists`: a second create of the same id.
  - `antigravity.sign_in_again_by_id`: signing in again with only `id` and
    `replace: true`, the callback arriving at the loopback listener.
  - `antigravity_second_account`: a second Antigravity account on a vault that
    already holds `antigravity:google`, signed in first through the same flow
    (that setup is not part of the sample). `labelled_sign_in` records start,
    watch and complete for `antigravity:google:work` with `replace: false`, its
    `params` being the `login.start` parameters; the second account uses another
    synthetic email. `connectors_list` is the listing after that commit, showing
    both rows; the labelled row also carries `label`. Its incarnations and
    `added_at_ms` are fixed values set after the writes. `start_exists` is the
    same start again, refused with `exists`. `start_invalid_label` is a start for
    `antigravity:google:two words`, refused with `invalid_params`: a label is one
    non-empty segment without `:`, whitespace, control characters or `|`. Neither
    refusal makes a provider request, starts a session or writes an audit row.
  - `refusals`: a rejected code, a failed token endpoint, a failed project
    discovery, a browser denial, a callback for another sign-in, invalid start
    parameters and a busy loopback port.

Regenerate the sample and `SHA256SUMS` from the handlers, not by hand; the test
compares fresh handler output with both:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum google_desktop_wire_samples
```
