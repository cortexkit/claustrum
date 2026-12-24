# Secrets for phone alerts, v1

These samples are for the authors of Connected Devices, Agent Coordination and both
phone apps. A vault that serves all of this announces `push-psk/v1`.
`cases.json` holds real requests and replies of the vault's own dispatch, made from fixed
keys and roots. `SHA256SUMS` holds its SHA-256 digest, so that a copy in another
repository can be checked.

## What the secret is

A computer seals its phone alerts with the key `kem:mac-push:<n>`. A key made by this
version of the vault or a later one also has a root: 32 random bytes, made together with
the key and kept in the same sealed record. The root never leaves the vault. Each paired phone's
secret is derived from it:

```text
psk    = HKDF-SHA256(salt = empty, ikm = root, info = "ck-push-psk-v1" || fingerprint, 32 bytes)
psk_id = the first 8 bytes of SHA-256("ck-push-psk-id-v1" || psk)
```

The labels are ASCII without a terminator. `fingerprint` is the phone's 16 raw bytes.
`psk` goes into the encryption of an alert (HPKE, RFC 9180, mode AuthPSK) as the
pre-shared key, and `psk_id` as its 8 raw bytes names it there. In JSON `psk_id` is 16
lowercase hex characters. A phone can check its own code with `derivation`: it lists the root, the
fingerprint, `psk` and `psk_id`, and the sender key they belong to. The phone gets only
`psk`, so it computes just the last line itself.

## `push.secrets_read {}` for a phone

- It is a query without parameters. The vault takes the phone from the route
  (`fed-phone:<fingerprint>` on a route of `reserved:callosum`). A request that names a
  phone is refused as `invalid_params`.
- `{"secrets": [{"key_id", "psk"}]}` has one entry for each active sender key with a
  root, newest first. `key_id` is the key id in the alert's envelope: 16 lowercase hex
  characters. `psk` is base64url without padding, 43 characters.
- A key without a root has no entry. That is no error: alerts sealed with that key use no
  secret. An empty list is a normal reply too.
- A paired app, a simulator, a paired computer and every module get `not_found`. A phone
  that isn't paired gets `phone_not_registered`. `pairing_unavailable` is transient:
  Connected Devices didn't answer in time whether the phone is paired.
- The vault can't see how the link between phone and computer is protected. Connected
  Devices must refuse the call on a link that isn't quantum-safe, before it reaches the
  vault. It must never write the reply to disk, a log or an error text.

## For Agent Coordination (`reserved:prefrontal`)

Every other caller gets `not_found`.

- `push.sender_keys_read {}` lists the active keys, newest first:
  `{"keys": [{"credential_id", "key_id", "public_key", "has_secret", "created_at_ms"}]}`.
  `public_key` is the X25519 key as 64 lowercase hex characters. `has_secret` says whether
  the key has a root. A key made without one never gets one. `created_at_ms` is the time
  when the key's row was made, as an integer in Unix milliseconds. Replacing the key under
  the same id doesn't change it. Only this operation returns it.
- `push.sender_key_next {}` makes the next key with its root, and gives
  `reserved:prefrontal` the permissions `read` and `seal` for exactly this key, all in one
  transaction. It answers `{"credential_id", "key_id", "public_key", "created"}`. While an
  older key still exists, the newest one is the next one: the call returns it with
  `created: false` and makes nothing. So there are never more than two keys, and the call
  can be repeated after a lost answer as long as an older key exists. If the answer about a
  computer's very first key is lost, a repeated call makes a second key: list the keys
  first, and call again only if the new key isn't there. A number is never used twice.
- `push.sender_key_retire {"credential_id"}` removes a key with its root and every
  permission for it: `{"outcome": "retired"}`. If the vault has no such key, it answers
  `{"outcome": "absent"}`. The newest key is refused with
  `push_key_in_use`/`permanent`. An id that isn't `kem:mac-push:<n>` is `invalid_params`.

Every operation can answer `store_error`/`transient`.

To seal an alert with a phone's secret, `credential.seal` takes
`phone: {"fingerprint", "psk_id"}` with the `info` `cortexkit-push-seal/v3/auth-psk` and
the `aad` `0x03 || key_id`. `phone` without this `info` and `aad`, and this `info`
without `phone`, are `invalid_params`.
If the vault can't derive the secret with this `psk_id`, it answers
`push_secret_unknown`/`permanent`. The sender then forgets the noted `psk_id` and seals this
alert with version 2. The cases that start with `seal_` show the refusals. A successful
seal differs each time, so there is no fixed sample of one here.

## Cases

Each case has the `caller` (the principal and harness of its route), the `request`, the
kind of `frame` and the complete `reply`. An `error` frame is only used for wrong
parameters. Every other refusal is an ordinary `response`.

Regenerate through the daemon's request handler:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support,credentials-module/test-support --bin ck-claustrum push_secret_samples_are_the_vaults_own_replies
```
