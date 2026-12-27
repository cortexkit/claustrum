# Delete a synced password saved on another computer

`samples.json` records `secret.list` and both steps of `secret.delete` through
the vault's real handlers. `inputs.json` gives the controlled clock, synthetic
identities and versions, public approval key, and local Connected Devices
replies. All vaults and keys are disposable test fixtures. No target computer
is contacted.

Each exchange contains the method, parameters, frame type, and reply body.
`statement_utf8` and `envelope_utf8` are JSON strings containing the exact
canonical UTF-8 bytes after unescaping (no final newline). Compare or sign the
decoded bytes, not a pretty-printed object. The request names the two item ids
in reverse order; the statement names them in ascending order.

The recorder checks the initial statement the handler issues, then pins only
its random request id in the isolated store with the existing test helper.
The recorded prepare is the handler's real idempotent reply to the repeated
request. The test verifies that the id and its dependent encodings are the only
changes and commits with the returned bytes. No released code takes fixed ids.

- `forwarded_*` and `fleet_*`: both list modes through attested Android and
  paired desktop routes. Their synthetic registered key signs the envelope
  for that route; the serving vault does not ask a second question.
- `unreachable_named_target` and `unpaired_unnamed_target`: trusted local
  desktop confirmation, not approval of a route to a paired vault. The prompt
  shows Birch from the local roster, or the full statement id if there is no
  name. These examples keep the listing vault's own `sudo`.
- `stale_version`, `stale_prepare`, and `change_between_prepare_and_commit`:
  a different version sent by the caller, a prepare from an out-of-date list,
  and a new sync version between prepare and commit, respectively. All return
  `not_found`. `update_needed` records a list with a readable item and an
  unreadable item for the same address, then `sync_update_needed` on prepare.
- `repeat_after_lost_reply` sends the exact same commit again and records the
  same reply, with only one deletion and audit entry.

The `derived` objects are not examples issued by this build. The invalid
reader case inserts U+200B into a valid statement's password name and derives
the matching envelope; the real reader's refusal is recorded. The other case
pairs a real list with a synthetic projection of a Connected Devices catalog
entry lacking `secret-delete-elsewhere/v1`. Although the list contains a copy
and the entry offers `secret.delete`, apps must not offer deletion elsewhere
or fall back to a name-only delete. This is not a recorded catalog response.

The separate two-vault trial transfers real sync lists between isolated
stores. It checks signed and locally confirmed deletion while the owner is
offline, preservation of the newer saved password after an offline change,
and delivery after sync is turned back on. It does not publish private keys,
password material, or the sync transport's plaintext.

To regenerate on the Linux build server, run:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib secret_delete_elsewhere_samples_regenerate_byte_for_byte
```

Return `inputs.json`, `samples.json`, and `SHA256SUMS` from the worker. Run the
same test without `CK_EMIT_SECRET_VECTORS` to compare each generated file and
the checksums byte for byte.
