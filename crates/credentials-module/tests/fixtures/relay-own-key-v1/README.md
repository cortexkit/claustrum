# Computer-owned GitHub relay key recordings

- `scoped.jsonl` captures the daemon's scoped list and reads as `reserved:plexus`
  with two entries, while the source is off, and after the source turns back on.
  The final row is the daemon's reply to the module's current-version report.
- `cli.jsonl` captures JSON stdout and exit codes from the support command's
  renderer. The four rows cover a ready key, an off source, a retryable limit,
  and a source that Service Connections has not asked to use.
- `relay-disconnect.jsonl` is the account service's switch recording; the daemon
  tests pass the recorded status and mint refusal bodies to its decoder as bytes.

All identifiers and the opaque payload returned by the fake relay are synthetic.
The daemon test fixes the identifier for each row's lifetime so list digests
are reproducible.

From a writable checkout, regenerate `scoped.jsonl` and `cli.jsonl` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib relay_own_scoped_wire_recording
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-cli --features credentials-core/test-support --lib relay_key_cli_wire_recording
```

From this directory, regenerate the checksum list with
`sha256sum cli.jsonl relay-disconnect.jsonl scoped.jsonl > SHA256SUMS`.
