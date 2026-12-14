# Token key v1.1 desktop samples

`desktop-key.json` records App Store Connect provider and connector rows,
`login.start` refusals, and `key.create` replies and refusals. An App Store
Connect key created without groups now has `groups: []` and no `category` in
`connectors.list`. The sample includes both the unlabelled key and a key with
`label: "work"` beside the catalog name. The earlier `token-key-v1` recordings
are unchanged. They show how `key.deposit` stores a key supplied by a paired
phone and how `credential.get_scoped` reads a token from a stored key.

Incarnations are replaced with placeholders, and creation timestamps are
omitted. No private field values or minted tokens are recorded.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum desktop_token_key_samples_are_producer_generated_and_pinned
(cd crates/credentials-module/tests/fixtures/token-key-v1.1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
