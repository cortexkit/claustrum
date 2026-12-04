# connectors-v1

Handler recordings for the connectors inventory and watch (§ 16 of
`docs/wire-contract-v1.md`). `empty.json` and `inventory.json` are Response
bodies, `watch.json` is the first StreamData body (with a fixed watch epoch), and
`phone-access-off.json` is the phone's setting-off Response body.

The `*.refused.unstamped.json` files are route Error bodies with code
`operator_carrier_required`, recorded from direct binds with no desktop stamp:
one each for `connectors.list`, `connectors.watch`, `enrollment.list`, and
`login.providers`. `SHA256SUMS` covers the eight JSON files.

Regenerate through the route handlers:

```sh
CK_EMIT_CONNECTOR_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum connectors_vectors_are_generated_by_handler_and_pinned_to_sha256sums
```
