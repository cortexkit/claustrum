# connectors-v2

`inventory.json` is a `connectors.list` Response body (§ 16 of
`docs/wire-contract-v1.md`). It shows a Voyage embeddings key, two OpenAI keys
with different labels and dates, named and unlisted Claude plans, and a retired
key whose name comes from the Model Catalog. The test fixes the stored timestamps
and incarnations before calling the real route handler. The reply's `version` is
its canonical rows hash: the rows sorted by `id`, serialized as compact JSON with
object keys in lexicographic order, then SHA-256 in lowercase hex (§ 16). It
changes whenever any row changes. `SHA256SUMS` pins each whole recording, so the
`version` inside it is pinned too. `inventory-groups.json` is a second
`connectors.list` Response body from a fresh store holding only a DeepSeek key
and a fal key, recorded the same way. `other-computers.json` is a third one, from a
fresh store with one Claude login. It shows the two members beside `rows`:
`hidden_logins`, for a login of the Mac Studio with the same id, and `lost_logins`,
for three logins that went with a removed computer. Cursor has no `sign_in`,
because an app can't start that sign-in. Each `lost_at_ms` is replaced by a fixed
value after recording. The other route recordings remain in `connectors-v1`.

Regenerate on Linux with:

```sh
CK_EMIT_CONNECTOR_V2_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib connectors_v2_vectors_are_generated_by_handler_and_pinned_to_sha256sums
```
