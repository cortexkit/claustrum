# secret-key-unusable-v1

Recorded replies for `secret.deposit` on the paired phone route and
`operator.op` carrying `admin.secret_put` on the trusted desktop route.
See [the wire contract](../../../../../docs/wire-contract-v1.md), §§ 15 and 20.

Each operation has four cases:

| File suffix | Result |
|---|---|
| `too_short.json` | Refuses a 15-byte key; `min_length` is 16. |
| `placeholder_text.json` | Refuses material containing the placeholder prefix. |
| `unsendable_character.json` | Refuses a key with an accent for a bearer or header location. |
| `stored.json` | Stores a 16-byte key. |

Refusals contain no material or supplied length. Phone cases all use the same
deposit ID: after the three refusals, the corrected deposit succeeds. The test
uses fixed synthetic keys and retains the recorded successful incarnation when
comparing or regenerating the replies. `SHA256SUMS` covers the eight JSON files.

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum secret_key_unusable_
```
