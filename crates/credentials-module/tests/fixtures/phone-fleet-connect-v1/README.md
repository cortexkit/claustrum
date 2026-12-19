# Phone samples: a connection item on a fleet vault, v1

`cases.json` records the phone (CKIOS) answering a connection item of a grants-form install
card on a vault whose secret permissions are in `fleet` mode, and, for contrast, on a vault
that has not switched. Every reply comes from the daemon's real handlers:
`secret.request_flow_approval` as Automations calls it, and `secret.approve` and
`secret.phone_keys_register` through the handler the phone's route calls, with a Connected
Devices stand-in listing the phone's pairing and a production build on the route. All keys,
ids and names are synthetic, and no sample carries secret material.

## Identities

`phone` in `cases.json` names them.

- The vault is `fed-computer:deadbeef100000000000000000000000` (box
  `deadbeef100000000000000000000000`) in fleet `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`. Both
  vaults in the set use this member id; `vault` on each case says which one answered.
- The phone is `11111111111111111111111111111111` (route
  `fed-phone:11111111111111111111111111111111`, pairing `pair-A`).
- `registered_approval_public_key_hex` is the approval key the phone registers with each
  vault through `secret.phone_keys_register`.
- `consent_public_key_hex` is the phone's Connected Devices consent key. The fleet vault
  counts it in its fleet key book (`fleet_counted_device_keys`) before any statement is
  filed; its fingerprint, `consent_key_fingerprint`, is the SHA-256 of the uncompressed
  key.

## Cases

Each case lists its `calls` in the order they ran, each with `method`, `request` and
`reply`. A `secret.approve` call also records `vault_after`: whether the connection
request is consumed, how many connection grants (`flow_entry_grants`) the vault holds,
and how many answers it saved for exact resends. The cases ran in the order they appear;
the refusals ran before the granted answer on the same fleet vault, so their
`vault_after` shows nothing granted.

| Case | Vault | What it shows |
| --- | --- | --- |
| `declared-install` | fleet | The phone registers its keys. One install (`client_features: ["flow-install-grants"]`) asks for a saved OpenAI key and a new Anthropic connection. The saved key comes back as a signed grant row (`binding`, `grant.payload_b64url`, `grant.record_b64url`, `deliver_until_ms`). The connection comes back as `approval_required` with a `ck-secret-flow-connect-statement/v1` statement in `statement_b64url`; the statement has no `mode` member. |
| `registered-key-refused` | fleet | Two answers signed with the registered approval key, neither granted. First, the envelope the phone must send (its `device_fingerprint` is the consent key's fingerprint) with the registered key's signature: the whole reply is `approval_invalid`. Second, the envelope a phone sends to a vault that has not switched (its `device_fingerprint` is the phone's route fingerprint): the route fingerprint is not in the fleet key book, so the item is refused with `approval_key_unknown`. After both, the request is still open, no grant exists and no answer is saved. |
| `consent-key-granted` | fleet | The same envelope as the first refusal, signed with the consent key: the item is `granted`, the request is consumed and one connection grant exists. |
| `forwarded-vault-registered-key` | forwarded | A vault that has not switched. The phone registers the same keys, the same connection item gets the same kind of connect statement, and the phone answers it with an envelope naming its route fingerprint, signed with the registered approval key: `granted`. Which key a vault accepts follows its permission mode. |

Every envelope is `ck-secret-use-envelope/v1` with one item, `decision: "allow"`,
`duration: "version"`, `grant_expires_at_ms: 0` and `issued_at_ms` equal to `at_ms`. The
signature is the DER form of a P-256 ECDSA signature over the envelope bytes.

## Values fixed for the recording

The vault draws 80 random bits for each statement's request id. The recording asks once,
renames the filed request to an id that keeps the drawn time part and ends in a serial
(`01MCC5RM000000000000000000` on the fleet vault, `…0001` on the other), with the statement
bytes rewritten to match, and records the reply to a second identical ask. The vault hands
back a request it filed for the same item only when the stored statement equals the one it
would build for that id, so the recorded statement is the vault's own. Grant row ids come
from a fixed counter, the clock is fixed at `at_ms`, the vault's master key and the
phone's two keys come from fixed seeds, and P-256 signatures are deterministic (RFC 6979), so
every recording gives the same bytes.

## Regenerating

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum phone_fleet_connect_samples_are_pinned
```

Without the environment variable, the same test records the cases again, checks each reply,
and compares both files byte for byte.
