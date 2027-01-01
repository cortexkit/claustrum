# Declared-grant vectors

`declared-grants-v3.3.json` is the current parser and approval wording sample. It adds the
category `chat-bot` and Chat Bots' `read` grant for it. Version 3.2 added plexus's exact `read`
grants for the two GitHub relay sign-ins, their approval wording and the refusals for another
module, operation and id. To regenerate the current one and its checksum, run:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core --features test-support --lib declared_grants_v3_3_vectors_add_chat_bots
```

The v1, v2, v3, v3.1 and v3.2 samples are historical and byte-identical. The parser cases of
v1, v3, v3.1 and v3.2 and the legacy wording are still checked against live code; v2 is checked
against its published checksum. Do not regenerate those versions.
