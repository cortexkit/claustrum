# Secrets page watch, v1

`watch.json` records four replies from the daemon route: the initial notice,
the notice after a timed permission is granted, the notice after that permission
expires without a write, and the refusal on a direct route without the trusted
desktop bind. All names
and permissions in the run are synthetic. Stream epochs and opaque versions are
replaced with fixed sample values after the test checks their shapes and equality.

Regenerate the recording and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib secret_watch_recording_is_producer_generated_and_pinned
```
