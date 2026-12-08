# Connect card media choice samples

`connect-media.json` records the trusted desktop handlers with
`media_keys_for_new_keys` set to `"ask"` and an approved connection card waiting
for a key in each case:

- `key_session.media_true` and `key_session.media_false` record `login.start`,
  `login.watch` and `login.complete` for new OpenAI keys. Start the session,
  open the watch, then complete the session. The stored key keeps its default
  `media-provider` group only for `media: true`. For `media: false` the watch's
  `done` event reports `media_dropped` in `notes`.
- `key.create.media_false` records App Store Connect creation. No token-key row
  defaults to `media-provider`, so the sample uses `media: false`; the success
  reply omits `media_dropped` because there was no group to drop.
- `login.start.media_null` records the `invalid_params` refusal for `media: null`.

As in the vault safety settings samples, `params` is the route request's
parameter object and replies show the frame kind and its JSON `body`. An empty
`StreamEnd` body is shown as `null`, not as JSON `null` on the wire. The enclosing
sample object is not a wire message. Session ids come from deterministic test
entropy. Key fields and the token-key reply's incarnation use placeholders.

The test compares fresh handler output with the sample and verifies `SHA256SUMS`.
Regenerate the sample and checksums from the handlers, not by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum connect_media_samples_are_producer_generated_and_pinned
```
