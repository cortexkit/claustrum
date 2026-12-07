# Desktop vault action samples v2

`desktop-vault-removal.json` adds three `operator.op` / `admin.remove` replies:
confirmation and removal, a person's decline, and unavailable operator presence.
Each reply records its frame kind and body. `SHA256SUMS` pins the JSON file.
All other samples remain in the unchanged `desktop-vault-actions-v1` set.

Regenerate through the handlers:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_vault_removal_samples_are_producer_generated_and_pinned
```
