# Delayed permission removal samples, v1

These are request and reply bodies from the vault's decoded route handler.
`reply_while_closed` is the response before the vault has caught up with delayed
permission removals. For grants that still exist, `reply_after_drain` is the
response to the identical request once the vault has caught up.

- `named-flow-key`: Automations (`reserved:basal`) runs an approved flow and
  asks for the named secret `key`. The retry returns the synthetic API key.
- `connection-entry`: the same flow asks for the key from an approved, bound
  connection. The reference belongs to the approval; a run names only the
  provider. The catalog hostname is checked locally; no network call is made.
- `scoped-category-read`: a module calls `credential.get_scoped` to read a key
  covered by a category grant approved on an access card. The retry returns the
  synthetic credential payload.
- `missing-flow-grant`: the named key exists, but this flow install has no grant.
  It gets ordinary `not_found` even while delayed removals are being read.

The vault itself waits up to 2 seconds before answering
`grant_revocations_pending` (`transient`). The caller may send the identical
request again after a pause. Nothing was used, recorded or shown to the person;
any other reply code keeps its meaning. No released vault sends this answer yet.

`grant_revocations_pending_samples_are_pinned` compares `cases.json` and
`SHA256SUMS` byte for byte. To re-record the samples from the handler:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum grant_revocations_pending_samples_are_pinned
```
