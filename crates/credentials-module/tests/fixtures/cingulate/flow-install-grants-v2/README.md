# Automation installs approved with one signature (v2)

An automation's install card can hold several keys, and connections that the
vault approves itself. In these samples the person checks once and the device
signs once for all of it: `consent.answer` carries `grantListSignature`, one
signature over a list of digests. The list holds the digest of every key's record
and, if the card has connections, of the vault's approval envelope. See
[One signature for an install card](../../docs/contracts/consent-phone-v2.md#one-signature-for-an-install-card-0750)
for the rules. [`flow-install-grants-v1`](../flow-install-grants-v1/README.md)
keeps the older answer with one signature for each record, which is still accepted.

Every exchange is `{method, params, reply}` or, for a refusal, `{method, params,
error}`. All of them come from the real handler. **`reply` is the handler's body;
the live frame wraps it in `{"result": …}`.** `error` is the refusal's `code` and
`message`, which the live connection sends as its error.

| File | Signed things | Contents |
|---|---|---|
| `two-keys.json` | 2 | Two keys and no connection. |
| `two-keys-and-connection.json` | 3 | Two keys and a new connection. |
| `one-key-and-connection.json` | 2 | One key and a new connection, with the vault's own record and statement. |
| `one-key.json` | 1 | One key. It has nothing to put on a list, so it keeps `grantSignatures`. |
| `signing-input.json` | | What each device signs for the first three cards. |
| `rsa-answer.json` | 3 | `two-keys-and-connection` answered by a paired desktop with an RSA-2048 key. |
| `signature-list-member.json` | | The same card with `signatureList: true` and, for three reasons, `false`; and two cards without the member. |
| `both-forms.json` | 2 | `two-keys` answered in one form and then in the other: a `conflict`, both ways round. |
| `refusals.json` | | Refused answers, one of each kind. The card stays pending after each. |

The connection statements and the key in `one-key-and-connection.json` are the
vault's recorded bytes, from `crates/cingulate-vectors/tests/inputs/connect-flow-v2.1`.
The other keys' records are synthetic, as in `flow-install-grants-v1`.

## The cards

Each card's file has:

- `filing`: Automations' `consent.request`.
- `get`: the served card on a paired phone.
- `approve`: under `paired-phone`, `paired-desktop` and `local-desktop` the
  `answer`, and `filer_get`, which is what Automations reads afterwards. Its
  `grant_containers` has one container for each key. After an answer with a list
  each container holds the same `digests` and `signature`. Such a container can
  be verified with `cortexkit-fleet-records` 0.2.2 or later; older versions refuse
  it.
- `decline`: the answer without a signature, and what Automations reads: no
  containers.

**`vault_part` is not from Approvals.** On the cards with a connection it shows
an example of the call that the app sends to the vault before the answer:
`secret.approve` with the envelope for all of the card's connections, the same
`digests` and the same signature. Approvals never sees the envelope. It only
checks that the list holds exactly one digest that isn't a record's. That is why
this part has no `reply`.

## `signatureList`

A pending card with 2 or more things to sign says with `signatureList` whether one
signature works on this computer. An app sends `grantListSignature` only when it is
`true`. With `false`, or without the member on such a card, it offers no approval.

`signature-list-member.json` has the served card of `two-keys-and-connection.json` in these cases.
`modules_with_signature_list` says for each module on the computer whether it lists
`signature-list/v1`; `null` means that the module list couldn't be read.

| Case | `signatureList` |
|---|---|
| `everything-up-to-date` | `true` |
| `vault-too-old` | `false` |
| `connected-devices-too-old` | `false` |
| `module-list-unreadable` | `false` |
| `one-signed-thing` | missing: a card with one key and no connection |
| `settled` | missing: the card after its approval |

In the other files everything is up to date.

## `signing-input.json`

For each card and device:

- `digests`: the signed list in its order. `of` names the entry whose record a
  digest belongs to (the SHA-256 of the bytes in that `record_b64url`), or
  `vault_envelope`: the SHA-256 of the bytes in `vault_envelope_b64url`.
- `text_b64url`: the exact bytes that are signed.
- `public_key_b64url` and `algorithm`: the public test key. P-256 keys are
  uncompressed SEC1 points and sign in DER with a low S. The RSA-2048 key is a
  SubjectPublicKeyInfo in DER and signs with PKCS #1 v1.5. The signer's
  fingerprint is the SHA-256 of these bytes; the envelope names it as
  `device_fingerprint`.
- `signature_b64url`: the signature in the recorded answer.

The keys are made from fixed numbers. They belong to no device. The clock is at
`1800000000000`.

Regenerate from the worktree root:

```sh
cargo run -p cingulate-vectors --example generate_flow_install_grants_v2_vectors --locked
cargo run -p cingulate-vectors --example generate_flow_install_grants_v2_vectors --locked -- --check
```
