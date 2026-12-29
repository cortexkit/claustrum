# `sudo-start/v1` wire samples

`samples.json` pairs `secret.use` params from `reserved:aft` with the reply to
Code Tools. The home vault holds only synthetic material; its paired computer
forwards each call. The `capabilities` list shows the asking vault's relevant
manifest capability, not a separate response field.

The first request opens a card. After approval, an identical command with a
new start ID opens its own card even though the first start has not fetched the
password. A request without an ID also opens its own card. The approved start
can still fetch the password once; repeating it after that opens a fresh card,
not a release. A malformed ID gets an Error frame. An older home that rejects
the unknown member produces `vault_update_needed`, naming the home to update.

The fixture uses the real forwarding, statement, phone approval and release
paths. It normalizes the generated request IDs' random suffixes and the test
secret incarnation in the pending replies. `SHA256SUMS` pins this README and
the recorded sample bytes. Regenerate on the build server with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --test federation sudo_start_samples_forward_binding_and_explain_an_old_home
```
