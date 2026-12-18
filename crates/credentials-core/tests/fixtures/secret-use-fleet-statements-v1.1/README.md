# Fleet secret-use statement samples v1

## Statement contract (next)

Here `(next)` marks the approved contract for the next release, whose version
number is not yet assigned.

These files record synthetic fleet statements through Cingulate's real filing,
operator-read and answer handlers. The signatures use a synthetic P-256 key
that no real vault trusts. Each filing refusal uses a fresh scratch store and
leaves no card.

The accepted agent-secret statement is `ck-secret-use-statement/v4`, with the v3
extended API-key shape. The accepted local-program statement is
`ck-secret-local-use-statement/v2`, with the local v1 shape. Local v2 accepts
both sudo and SSH signing; the SSH sample keeps v1's `program: "ssh"`,
`use: "ssh_sign"`, `target`, `key`, `command` and `workdir`, and has no `secret`,
`expects`, `undoable` or `purpose`. All fleet versions add `mode: "fleet"`, omit
`asking_member_id`, and name the issuing vault as
`member_id: "fed-computer:<32 lowercase hex>"`. Fleet statements may list only
`once` and `session` in `durations`; other durations are filing refusals. Legacy
versions keep their existing duration rules, including `hour` for v1 SSH.

Readers declare `clientFeatures: ["secret-use-approval",
"secret-use-envelope"]`. The served `secretUse.computer` is resolved through
Connected Devices exactly like grant-card computer names. The v4 and local v2
SSH examples name `Study computer`; the local v2 sudo example uses an unlisted
machine id and falls back to `Unknown computer ‹33333333›`.

## Files

- `v4-filing.json`, `v4-get.json`, `local-v2-filing.json` and
  `local-v2-get.json`: accepted filings and their served computer names.
- `local-v2-ssh-filing.json` and `local-v2-ssh-get.json`: an SSH signing statement
  with `durations: ["once"]`, rendered like the v1 SSH card plus
  `secretUse.computer`.
- `v4-answer.json` and `local-v2-answer.json`: paired answers for agent-secret
  `session` and local sudo `once`; both use the consent-key fingerprint and
  exact duration-based expiry. The corresponding `*-requester-get.json` files
  return the signed bytes.
- `local-v2-ssh-answer.json` and `local-v2-ssh-requester-get.json`: the paired
  phone's signed `once` answer, with a 64-hex consent-key fingerprint and
  `grant_expires_at_ms` exactly 600,000 ms after issuance, and the requester's
  subsequent read of the exact envelope and signature.
- `v4-filing-refusals.json`, `local-v2-filing-refusals.json` and
  `local-v2-ssh-filing-refusals.json`: missing `mode`, present
  `asking_member_id`, and malformed `member_id` cases for each version. The v4
  file also refuses `permanent`, and the SSH file refuses `hour`, at filing.
- `older-reader-list.json`, `older-reader-get.json` and
  `older-reader-answer.json`: a reader without `secret-use-envelope` gets an
  empty list, `elicitation_not_found`, and
  `elicitation_secret_use_envelope_required`, respectively. Its answer does not
  settle the card.

## Changes since the `secret-use-fleet-statements-v1` tag

The tagged corpus contained the v4 agent-secret and local v2 sudo filing, read
and signed-answer samples.

- Add the `local-v2-ssh-*` filing, operator read, signed answer, requester read
  and filing-refusal samples for SSH signing with `durations: ["once"]`.
- Restrict fleet statement durations to `once` and `session`. The v4 samples now
  offer only those two values, `v4-filing-refusals.json` adds `permanent`, and
  the SSH refusals add `hour`; legacy v1 SSH still accepts `hour`.
- `SHA256SUMS` records the new and changed vector and README digests.

Regenerate all JSON files, or append `--check` to compare without writing:

```sh
cargo run --locked -p cingulate-vectors --example generate_secret_use_fleet_statement_vectors
cargo run --locked -p cingulate-vectors --example generate_secret_use_fleet_statement_vectors -- --check
```

`SHA256SUMS` covers `README.md` and every generated JSON file, in filename order;
it does not cover itself. Do not edit generated records by hand.
