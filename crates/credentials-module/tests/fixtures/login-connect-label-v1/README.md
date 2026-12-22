# Add a labelled key to an approved connection

Each recording starts with a fresh test vault. The test files and approves a
`by_provider` request for `openai` under the name `openai-second`, with
`connect_ref: "install:openai-second"`, before saving the default key. Filing
first ensures the request asks for a connection rather than access to an
existing key. The default `apikey:openai` is then saved without a reference.
`connect.describe` reports `connected: true` because that key is active, but
`secret.flow_install_status` still reports `openai-second` as `pending` with no
`bound` member. The status calls use the automation's `reserved:basal` route.

- `login-connect-label.json` starts with an excerpt of `login.providers`:
  only the OpenAI API-key entry. A `login.start` with the reference but no id
  returns `invalid_params`: without an id OpenAI starts a browser sign-in, and a
  reference is only valid in key mode. Always send the id.
  With the explicit default id and `replace: false` it returns `exists`; with
  `replace: true` and the reference it returns `invalid_params`. The status is
  unchanged after each refusal. Starting `apikey:openai:work` with the same
  reference succeeds. Open `login.watch` on that session before submitting
  the new key with `login.complete`. The watch reports `done`, status is
  `granted` with `bound: true` under the original name, and `connectors.list`
  shows both keys. Starting a third key (`apikey:openai:extra`) with the same
  reference returns `connect_ref_bound`; the connection stays pinned to `work`.
- `key-deposit-connect-label.json` uses the paired phone route for
  `connect.describe` and `key.deposit`. Leaving out `label` returns `exists`
  without changing the default key's incarnation or version or binding the
  connection. Using `label: "work"` and a new `deposit_id` returns the new key's
  `id` and `incarnation` and binds the connection. An identical resend returns
  the original `id` and `incarnation` without a new audit row or a change to
  the pin. A deposit with the same label and another `deposit_id` returns
  `connect_ref_bound` and leaves the pin on the new key. Registration is setup, not part of
  the recording.

`steps` lists calls in request order. Each `params` is the route request's
parameter object; replies show the frame kind and its JSON `body`. An empty
`StreamEnd` body is shown as `null`, not as JSON `null` on the wire. The enclosing
objects aren't wire messages. Approval is fixture setup; the default-key login
is included. Session ids and sealed phone requests use fixed test inputs. The
Desktop's synthetic key input appears as `<api-key>`; the phone requests seal
synthetic keys, not live credentials. The listing's `added_at_ms` is fixed in
the test store. The recording substitutes fixed values for generated
incarnations and `<version>` for the listing digest over the real rows.

The test compares fresh handler output with both samples and verifies
`SHA256SUMS`. Regenerate the samples and checksums from the handlers, not by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum login_connect_label_samples_are_producer_generated_and_pinned
```
