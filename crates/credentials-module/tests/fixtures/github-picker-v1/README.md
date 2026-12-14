# GitHub picker v1 producer samples

`samples.json` pairs `github.installations` and
`github.installation_repositories` requests with the vault's reply frames.
An in-process relay stand-in supplies only synthetic accounts, repositories,
and installation ids. Each entry records the route request's `method` and
`params` alongside the reply's frame kind and JSON `body`. `Response` bodies
carry `result`; the unstamped case is a transport `Error` with `code` and
`message` and never reaches the relay.

Cases:

- `installations-two`: two installations, one `User` and one `Organization`,
  with the second reporting `contents_read: false`.
- `installations-empty`: no installations.
- `repositories-page-one`: first page for installation `1102` carrying
  `cursor: synthetic-cursor-0001`.
- `repositories-page-two`: last page for the same installation requested with
  that cursor and replying without one.
- `installations-disabled`: relay routes switched off, so `github_unavailable`
  with the message `GitHub repository access isn't turned on yet`.
- `installations-sign-in-required`: `account_sign_in_required`.
- `repositories-rate-limited`: `rate_limited` with `retry_after_ms: 60000`.
- `installations-unstamped`: the same installations request on a route without
  the daemon's live trusted-desktop stamp, refused with transport `operator_carrier_required`.

Verify with `sha256sum -c SHA256SUMS` from this directory. The
`github_picker_samples_are_producer_generated_and_pinned` test checks the exact
bytes and digests. To regenerate intentionally:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum github_picker_samples_are_producer_generated_and_pinned
```
