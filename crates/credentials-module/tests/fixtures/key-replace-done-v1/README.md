# The end of a key replacement in a login session

The desktop app replaces an API key with a key-mode `login.start` that carries
`replace: true`, and learns on `login.watch` how it ended. In both cases one
approved automation uses `apikey:openai:work` when the key is replaced. Start
the session, open the watch, then complete the session with the new key.

- `confirmed-replacement.json`: the person confirms at the computer that the
  automation goes on with the new key. The `done` event carries
  `automations_kept: 1`.
- `unavailable-replacement.json`: the computer couldn't ask anybody, because
  nobody was at it (`no_presence`). The key is replaced all the same, and the
  automation needs a new approval. The `done` event carries
  `automations_waiting: 1`. If the person says no, the event is the same.

`done` never carries both members, and carries neither if no automation used the
key. `operator.confirm` shows the summary the person was asked with and how the
question ended; it isn't the message itself.

`params` is the route request's parameter object. Replies show the frame kind and
its JSON `body`. An empty `StreamEnd` body is shown as `null`, not as JSON `null`
on the wire. Session ids come from fixed test input. The key is a synthetic
placeholder and appears as `<api-key>`. The first key and the automation's
approval are test setup and not part of the samples.

The test compares fresh handler output with the samples and verifies
`SHA256SUMS`. From the repository root, regenerate the samples and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib key_replace_done_samples_are_producer_generated_and_pinned
```
