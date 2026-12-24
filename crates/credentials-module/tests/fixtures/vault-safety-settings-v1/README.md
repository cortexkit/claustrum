# Vault safety settings samples for the desktop app

`vault-safety-settings.json` records the desktop handlers' requests and replies:

- `login.providers.automatic` and `login.providers.ask` contain the full catalog
  replies. Only eligible key rows at `"ask"` carry `media_choice: true`.
- `key_session.media_true` and `key_session.media_false` record `login.start`,
  `login.watch` and `login.complete` for new OpenAI keys at `"ask"`. Start the
  session, open the watch, then complete it. The watch sends `waiting` and then
  `done`, with `media_dropped` in `notes` only for `media: false`.
- `apikey.create.media_true` and `apikey.create.media_false` record new keys at
  `"ask"` for a registered, non-catalog service whose default group is
  `media-provider`. The success reply has `media_dropped: true` only for
  `media: false`.

Each method's `params` is the route request's parameter object. Reply entries
name the frame kind and its JSON `body`. An empty `StreamEnd` body is represented
by `null` in the sample, not by JSON `null` on the wire. The enclosing sample
object is not a wire message. Key inputs are placeholders. The test injects a
deterministic source for session ids and replaces reply incarnations with a fixed
sample value after checking them against the store.

The test compares the samples to fresh handler output and verifies the
`SHA256SUMS` pin. Regenerate both files from the handlers, not by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum vault_safety_settings_samples_are_producer_generated_and_pinned
```
