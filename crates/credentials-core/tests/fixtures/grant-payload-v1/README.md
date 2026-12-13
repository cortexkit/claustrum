# Grant payload and card vectors, v1

All agents, devices, accounts and repositories are invented. The
[contract](../../docs/contracts/grant-payload-v1.md) defines the signed bytes
and the card. The vectors do not include signatures or exercise guard policy.

| File | Content |
| --- | --- |
| `valid.json` | Six payloads: the credential vault's numeric GitHub App ID and lowercased repository key; all holder, subject and resource kinds; a 64-row approval; two agent holders in one approval; a `keep_existing` migration batch; and the row-key and UTF-8 ordering edge cases. |
| `refusals.json` | The carrying record, payload bytes and exact `{code, field}` for each rejected input. Includes duplicate and noncanonical JSON, unknown members at every level, mismatches, and grammar, size, ordering and uniqueness checks. |
| `SHA256SUMS` | SHA-256 of both JSON files and this README. |

Decode `payload_utf8` as a JSON string, then UTF-8 encode its value without
adding a newline. A refusal may instead give `payload_hex` (decode hex to raw
bytes) or `payload_repeat` (repeat the UTF-8 bytes of `utf8` exactly `count`
times). Pass `record` as the carrying record facts. For a valid payload, render
with each `renders` entry's `names` and compare the resulting JCS bytes to
the UTF-8 bytes of its `card_jcs` string. `full` names two machines alike;
`partial` gives one machine a name identical to the other's fallback;
`empty` gives neither machine a name. The two machine IDs share eight digits.

`row-key-escaping-and-byte-order` distinguishes a separator in a subject ID
from one in a resource key, a literal `*` from no resource, a literal `%2A`
from an escaped `*`, and two resource kinds with the same key. It also keeps
NFC and NFD spellings of `é` as distinct action IDs in UTF-8 byte order.

Regenerate from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_grant_payload_vectors --locked
```

Append `-- --check` to compare without writing.
