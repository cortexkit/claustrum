# Declared-grant vectors

`declared-grants-v3.json` is the current parser and approval wording sample. It
adds the `connector` plain name to the category table. To regenerate it and its
checksum, run:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core --features test-support --lib declared_grants_v3_vectors_are_emitted_by_parser_and_wording_code_and_pinned
```

The v1 and v2 samples are historical. The v1 parser cases and wording are still
checked against live code; v2 is checked against its published checksum. Do not
regenerate either version.
