# Batch cards approved with one signature (v2)

A card can hold several permission records. In these samples the person checks
once and the device signs once: `consent.answer` carries `grantListSignature`,
one signature over the list of all the records' digests. See
[One signature for a whole card](../../docs/contracts/consent-phone-v2.md#one-signature-for-a-whole-card-0750)
for the rules. [`grant-card-batch-v1`](../grant-card-batch-v1/README.md) keeps
the older answer with one signature for each record, which is still accepted.

Every exchange is `{method, params, reply}` or, for a refusal, `{method, params,
error}`. All of them come from the real handler. **`reply` is the handler's body;
the live frame wraps it in `{"result": …}`.** `error` is the refusal's `code` and
`message`, which the live connection sends as its error.

| File | Contents |
|---|---|
| `two-records.json` | A card with an agent's secret and an automation's secret, two of the records in `grant-card-batch-v1`. |
| `six-records.json` | The vault's own filing when a person switches to secrets on all computers: one agent and five automations keep what they can use. |
| `signing-input.json` | What each device signs for the two cards. |
| `rsa-answer.json` | The card with two records, answered by a paired desktop with an RSA-2048 key. |
| `signature-list-member.json` | The same card with `signatureList: true` and, for three reasons, `false`; and two cards without the member. |
| `both-forms.json` | A card that was answered in one form and then in the other: a `conflict`, both ways round. |
| `refusals.json` | Refused answers, one of each kind. The card stays pending after each. |

## The two cards

Each of the first two files has:

- `filing`: the vault's `consent.request`.
- `get`: the served card on a paired phone.
- `approve`: under `paired-phone`, `paired-desktop` and `local-desktop` the
  `answer`, and `filer_get`, which is what the vault reads afterwards. Its
  `grant_containers` has one container for each record, in the card's order. Each
  container holds its own record and payload, and the same `digests` and
  `signature`. A container can be verified with `cortexkit-fleet-records` 0.2.2 or
  later; older versions refuse it.
- `decline`: the answer without a signature, and what the vault reads: no
  containers.

## `signatureList`

A pending card with 2 or more things to sign says with `signatureList` whether one
signature works on this computer. An app sends `grantListSignature` only when it is
`true`. With `false`, or without the member on such a card, it offers no approval.

`signature-list-member.json` has the served card of `two-records.json` in these cases.
`modules_with_signature_list` says for each module on the computer whether it lists
`signature-list/v1`; `null` means that the module list couldn't be read.

| Case | `signatureList` |
|---|---|
| `everything-up-to-date` | `true` |
| `vault-too-old` | `false` |
| `connected-devices-too-old` | `false` |
| `module-list-unreadable` | `false` |
| `one-signed-thing` | missing: a card with one record |
| `settled` | missing: the card after its approval |

In the other files everything is up to date.

## `signing-input.json`

For each card and device:

- `digests`: the signed list in its order. `of` names the record a digest belongs
  to: the SHA-256 of the bytes in that `record_b64url`.
- `text_b64url`: the exact bytes that are signed.
- `public_key_b64url` and `algorithm`: the public test key. P-256 keys are
  uncompressed SEC1 points and sign in DER with a low S. The RSA-2048 key is a
  SubjectPublicKeyInfo in DER and signs with PKCS #1 v1.5. The signer's
  fingerprint is the SHA-256 of these bytes.
- `signature_b64url`: the signature in the recorded answer. The signatures here come
  out the same on every run. A real device's P-256 signatures usually differ each
  time.

The keys are made from fixed numbers. They belong to no device.

## Times

The clock is at `1800000000000` for the card with two records and at
`1794355300123`, the time of the vault's filing, for the one with six.

Regenerate from the worktree root:

```sh
cargo run -p cingulate-vectors --example generate_grant_card_batch_v2_vectors --locked
cargo run -p cingulate-vectors --example generate_grant_card_batch_v2_vectors --locked -- --check
```
