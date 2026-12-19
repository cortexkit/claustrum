# Labelled catalog key samples

`login-labelled-key.json` records the trusted desktop handlers adding a second
OpenAI API key under a label, on a vault that already holds `apikey:openai`.
Before recording, the test stores `apikey:openai` through the same key session
(start, watch, complete); that setup is not part of the sample.

- `labelled` records `login.start`, `login.watch` and `login.complete` for
  `apikey:openai:work` with `replace: false`. Start the session, open the watch,
  then complete the session with the key. The watch ends with `done`.
- `connectors.list` is the listing after that commit. It shows both
  `apikey:openai` and `apikey:openai:work`, each with `fusiform_provider_id`
  `openai` and the `llm-provider` group. The labelled row also carries `label`.
- `exists` records the same `login.start` again with `replace: false`. It is
  refused with `exists` and starts no session.
- `invalid_params` records `login.start` for `apikey:openai:two words`. A key
  label follows the `key.create` naming rule: one non-empty segment without `:`,
  whitespace, control characters or `|`. The refusal comes before any provider
  request or storage.

As in the connect card media samples, `params` is the route request's parameter
object and replies show the frame kind and its JSON `body`. An empty `StreamEnd`
body is shown as `null`, not as JSON `null` on the wire. The enclosing sample
object is not a wire message. Session ids come from deterministic test entropy.
The key is a synthetic placeholder and appears as `<api-key>`. The listing's
incarnations and `added_at_ms` are fixed values set after the writes.

The test compares fresh handler output with the sample and verifies `SHA256SUMS`.
Regenerate the sample and checksums from the handlers, not by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum login_labelled_key_samples_are_producer_generated_and_pinned
```
