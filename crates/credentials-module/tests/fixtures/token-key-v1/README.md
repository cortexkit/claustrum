# Token key desktop samples

`desktop-key.json` records App Store Connect provider and connector rows, the
`login.start` redirect to `key.create`, and `key.create` replies and refusals.
It is produced by driving the real daemon handlers. Credential incarnations
are replaced with `<incarnation>`; field values are never written.

To regenerate the sample and its checksum:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum desktop_token_key_samples_are_producer_generated_and_pinned
```
