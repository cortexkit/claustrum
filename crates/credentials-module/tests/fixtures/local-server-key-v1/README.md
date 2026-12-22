# Local MCP server environment key samples

`local-server-key.json` follows a Desktop form saving `FILES_TOKEN` for a local
MCP server named `acme-files`. Each step shows the request params and the vault's
reply frame. Where a step opens a route, `bind` shows the daemon's `route.bind`
request and the vault's acknowledgement.

1. On a trusted Desktop route, save the key with `apikey.create`. The reply
   gives Desktop the vault `id` and the record's `incarnation`. Use the plain
   `id` in the adapter's setting: `{"vault_ref":"apikey:mcp-env-acme-files:FILES_TOKEN"}`.
2. Creating the same name again returns `exists`; it does not replace the key.
3. A server name containing `-gw-` returns `gateway_name`. That part of a name
   is reserved for gateway keys.
4. Desktop can see the saved key in `connectors.list`. The row has no groups.
5. On a route bound for `reserved:mcp-stdio-adapter` without the reference,
   `credential.get_scoped` returns `not_found`.
6. Once the settings are approved, the daemon puts the approved revision and
   the vault id in the bind's `caller.settings_credentials`. The adapter can
   now read the key on that route.
7. `reserved:plexus`, on its own route without the reference, gets `not_found`.
8. When the server is removed from the approved settings, the adapter's next
   bind carries an empty `refs` list. The read returns `not_found` again, but
   Desktop still sees the same key row: removing the reference did not delete it.
9. A reference to an opaque vault entry also returns `not_found`. Settings
   references only let the module read API keys.

A computer whose settings are not approved (an *unstamped* computer) sends no
`settings_credentials`. The adapter gets no key access from settings there.

`<api-key>` stands in for a synthetic string in the create request and for the
returned byte array in the successful read. The producer checks the bytes
before redacting them. It fixes the creation time and substitutes a stable
incarnation after checking the actual create receipt. `SHA256SUMS` pins this
README and the JSON.

From the repository root, regenerate from the vault handlers with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum local_server_key_samples_are_producer_generated_and_pinned
```
