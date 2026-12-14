# Remote MCP header key samples

`mcp-remote-key.json` records a trusted desktop `apikey.create` for a remote MCP
server, its `connectors.list` row, and `credential.get_scoped` and
`credential.list_scoped` replies for `reserved:plexus` with only category grants
for `connector`. It records the `invalid_name` replies for malformed labels and
the `exists` refusal when a second create tries to store a different key under
the same name. The producer checks that the original key bytes are unchanged.
Names and key bytes are synthetic. After checking that the create receipt
contains the stored record's incarnation (a random per-record value that
changes whenever the key is re-created), the producer substitutes a fixed value
for it. The creation time is also fixed for the inventory row.
`SHA256SUMS` pins this README and the JSON.

From the repository root, regenerate from the vault handlers with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum mcp_remote_key_samples_are_producer_generated_and_pinned
```
