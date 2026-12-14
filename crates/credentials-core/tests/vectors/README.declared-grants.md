# Declared-grant vectors

`declared-grants-v3.1.json` is the current parser and approval wording sample. It
adds entorhinal's exact `installation_token` grant, its approval wording and the
principal, category-selector and exact-id refusals. To regenerate it and its checksum, run:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core --features test-support --lib declared_grants_v3_1_vectors_add_the_installation_token_case_and_refusals
```

The v1, v2 and v3 samples are historical and byte-identical. The v1 parser cases and
legacy wording are still checked against live code; v2 and v3 are checked against their
published checksums. Do not regenerate those versions.
