# secret-fleet-readers-v1

Readers-first samples for fleet secret permissions. Every reply was recorded from the
daemon's real handlers; nothing here was written by hand. Readers: Approvals (CINGU), the
phone (CKIOS), Desktop (CKDESK) and Automations (BASAL). None of these samples carries a
secret value: each recording test refuses one that does.

Record again with `CK_EMIT_SECRET_VECTORS=1` and the test named under each file, then
review the diff:

```
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum reader_samples
```

Ids, clocks, digests and signatures change on every recording, so the tests compare
only what all recordings share (`check.rs`): the members, array order, every status,
code and enum value, and the decoded contents of each base64url member. The files hold
the exact bytes of one recording, which readers decode and replay.

The vault is computer `0000000000000000000000000000000a` (member
`fed-computer:0000000000000000000000000000000a`) in fleet `0000000000000000000000000000000f`.
The approving device is `00000000000000000000000000000009`; its Connected Devices consent
key signs every `secret.approve` envelope and every Approvals answer.

## approve-envelopes.json

`secret.approve` on the phone's route on a vault in `"fleet"` mode
(`secret_approve_reader_samples_from_real_handlers`). Each case lists the statements its
envelope answers (`statements_b64url`, as the vault filed them) and the call
(`params`, `reply`). Paired Desktops answer the same way.

| case | reply |
| --- | --- |
| `once-granted` | a worker's local-only card (`ck-secret-use-statement/v4`), `once`: `granted` |
| `session-granted` | a head's card's local statement, `session`: `granted` |
| `once-refused-signature` | the vault rejects a well-formed signature: whole-reply `approval_invalid` |
| `session-refused-local-program` | `ck-secret-local-use-statement/v2` answered `session`: `mode_unsupported` |
| `hour-refused` | `hour` exists only as a signed record: `mode_unsupported` |
| `wrong_computer` | an item naming a request this vault never filed |
| `mode_changed` | a mode switch during review: the statement was issued in `"forwarded"` (today's statement, no `mode` member) and answered after the switch |
| `mixed_mode` | one fleet and one forwarded statement in one envelope |
| `approval_key_unknown` | a consent key the fleet key book does not hold |
| `pairing_revoked-no-generation` | a device counted after the card was filed has no generation on file |
| `pairing_revoked-re-paired` | the device re-paired under the same fingerprint after filing |
| `pairing_revoked-removed` | the device's pairing was removed after filing |

The five envelope-wide refusals (`wrong_computer`, `mode_changed`, `mixed_mode`,
`approval_key_unknown` and the three `pairing_revoked-*` cases) refuse every item of the
envelope with the same code.

## card-answers.json

Answers read from the Approvals feed (`approvals_feed_answer_reader_samples_from_real_handlers`).
Each case holds the card the vault filed (`consent.request` params), the feed record that
answered it, and what follows: whether the card is still open, the next `secret.use`
status, and whether that call filed a fresh card.

| case | answer |
| --- | --- |
| `once-choice` | a worker's local-only card answered `allow` with a `once` envelope |
| `session-choice` | a head's card answered with its local choice `session` |
| `once-refused-signature` | a `once` envelope signed by another key: void, a fresh card is filed |
| `session-refused-envelope-mismatch` | a validly signed `once` envelope for a `session` choice: void |
| `decline` | signs nothing; the same call files no card until the cooldown ends |
| `record-choice` | a record-backed alternative's grant container, which the guard applies |

## flow-requests.json

The fleet connection cases are superseded by [connect-flow-v2](../connect-flow-v2/README.md).

`secret.request_flow_approval` for Automations
(`flow_request_reader_samples_from_real_handlers`). Each case names the vault's mode.

| case | mode | reply |
| --- | --- | --- |
| `declared` | fleet | `client_features: ["flow-install-grants"]`: the signed grant row |
| `undeclared-refused` | fleet | no `client_features`: `client_feature_required` with `detail.feature` |
| `connection-item` | fleet | a connection item without the member: today's connect statement |
| `connection-item` | forwarded | the same item: today's connect statement |
| `declared-connection-only` | fleet | a declared request asking only for a connection item: today's connect statement |
| `member-present` | forwarded | the member is accepted and ignored: today's statement reply |
| `mixed-flow-and-connection-batch` | fleet | one install's saved-key item (signed grant row) and connection item (statement), then the phone's `secret.approve` of the connection statement (`version`) |

## removals.json

Each grant removal and secret delete call
(`removal_and_delete_reader_samples_from_real_handlers`), on three vaults:

- `forwarded-single-computer`: before the switch, on a vault that is its own secrets home;
- `forwarded-not-home`: before the switch, on a vault whose secrets home is another
  computer;
- `fleet-not-home`: after the switch, on the same kind of vault. Its
  `revoke_records` are the `fleet-revoke/v1` records the three removals queue for
  Connected Devices to sign and deliver.

| call | route |
| --- | --- |
| `phone-revoke` | the phone's `secret.revoke_grant` |
| `admin.secret_revoke_grant` | Desktop's operator route (`operator.op`), v2 |
| `permissions.revoke` | the local operator's signed admin op, after `permissions.list` |
| `phone-delete` | the phone's `secret.delete`: a statement, then the envelope signed with the phone's per-vault key |
| `desktop-delete` | Desktop's Secrets-page `secret.delete`: a statement, then the local trusted Desktop's unsigned commit |
| `admin.secret_delete` | `ck auth secret delete`'s signed admin op, v2 |

Before the switch a removal deletes the local row. After it a removal of a fleet grant
answers `revoked` and queues a signed revoke. After the switch `permissions.list` lists
the remaining fleet secret grant as a `fleet:` row, and `permissions.revoke` names that
row's id (see `../permissions-secret-fleet-v1/`).

## switch-cards.json

The secrets switch's re-approval card as the filing pass sends it
(`switch_card_reader_samples_from_the_filing_pass`): `batch` carries `grant.records`
(behind `grant-card-batch/v1`) for two mapped permissions; `single-record` is the
ordinary card when one permission maps.

These two cards are superseded: their payloads say `decision:"use"`, but the vault now
files `decision:"keep_existing"`. Use the
[v1.1 cards](../secret-fleet-readers-v1.1/switch-cards.json).

## Not here

The Secrets page listing's new optional members (an inert copy's target computer and
removed state, and catch-up pending) are not served yet, so they have no samples.
