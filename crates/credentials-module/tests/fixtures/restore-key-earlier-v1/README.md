# Restore with an earlier recovery key

The recorded cases use synthetic recovery keys and the vault's restore adapter.
They cover a step that needs an earlier recovery key, with and without its
public ID; entering another key and the right key; choosing to skip; and the
step's answer after a skip. The entry and skip cases include the management
reply and the helper's stdout. The step cases include its stdout and exit code.
Neither the words nor the key bytes are recorded.

Regenerate only this set with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib restore_key_earlier_v1_recordings
```
