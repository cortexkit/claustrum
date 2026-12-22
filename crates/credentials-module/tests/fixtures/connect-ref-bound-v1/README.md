# One key for a connection reference

Vaults advertising `connect-ref-bound/v1` refuse another flow-usable key for a
live `(provider, connect_ref)`, even if the request uses the existing name.

- `desktop.json`: two key sessions start before either saves. The first save
  succeeds. The other session ends with `connect_ref_bound` on `login.watch`.
  Later `login.start` calls with a different name and with the same name both
  refuse immediately. App Store Connect `key.create` likewise refuses a second
  labelled key, and a retry with the existing label says `connect_ref_bound`
  rather than `exists`.
- `phone.json`: the first phone deposit succeeds. Sending the identical envelope
  returns the original identity; new deposits for the same reference refuse
  with either label. After removing the key, the old install is `ended` with
  `bound: true`. Another install requests and approves the same reference and
  waits without `bound`. Saving a new key grants the waiting install and leaves
  the old one `ended`.

Steps show handler output. Secret inputs are synthetic; plaintext keys and the
private-key field are redacted. Session ids and sealed deposits use fixed test
inputs. Generated incarnations and approval request ids are replaced with fixed
values; the approval statement is decoded to show its connection selector.
The initial approval and the confirmation of the later request are test setup.

Regenerate the samples and checksums from the handlers:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum connect_ref_bound_samples_are_producer_generated_and_pinned
```
