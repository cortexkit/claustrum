# Bus hub TLS rotation v1 samples

See [Purpose-bound ck-bus signing keys](../../../../../docs/wire-contract-v1.md#purpose-bound-ck-bus-signing-keys).
`cases.json` records five calls through the real vault dispatcher. `principal`
and `has_exact_sign_grant` describe the route and vault setup; neither is part of
the wire request. `request_utf8` and `reply_utf8` preserve the exact JSON body
bytes, without a transport header or trailing newline. `reply_frame` names the
kind of frame sent by the vault.

These are synthetic test keys only. The initial Ed25519 seed is 32 bytes of
`0x24`; the replacement seed is 32 bytes of `0x65`. The real vault generates a
fresh random key for each replacement. The `retried` case returns the same
reply as `rotated` without a second write. An unknown parameter yields an
`Error`. A read grant without a sign grant, or a call from another reserved
module, yields the uniform `not_found` in a `Response`.

Verify from this directory with `sha256sum -c SHA256SUMS`. The producer test
checks both the recorded bodies and their hashes. To regenerate from the
workspace root, run:

```sh
CK_EMIT_BUS_HUB_TLS_ROTATE_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum bus_hub_tls_rotate_samples_match_live_dispatch
```
