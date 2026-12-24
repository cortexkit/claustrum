# Declared-grant vectors

`declared-grants-v3.2.json` is the current parser and approval wording sample. It adds
plexus's exact `read` grants for the two GitHub relay sign-ins, their approval wording and
the refusals for another module, operation and id. To regenerate it and its checksum, run:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core --features test-support --lib declared_grants_v3_2_vectors_add_the_relay_sign_ins
```

The v1, v2, v3 and v3.1 samples are historical and byte-identical. The parser cases of v1,
v3 and v3.1 and the legacy wording are still checked against live code; v2 is checked
against its published checksum. Do not regenerate those versions.
