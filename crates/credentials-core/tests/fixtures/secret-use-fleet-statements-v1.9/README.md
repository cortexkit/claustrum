# Fleet secret-use statement samples v1

## Statement contract (next)

Here `(next)` marks the approved contract for the next release, whose version
number is not yet assigned.

These files record synthetic fleet statements through Cingulate's real filing,
operator-read and answer handlers. The signatures use a synthetic P-256 key
that no real vault trusts. Every fleet card's sender is `reserved:claustrum`.
Each filing refusal uses a fresh scratch store and leaves no card.

The accepted agent-secret statement is `ck-secret-use-statement/v4`. Its `use` is
exactly the `use` a v2 or v3 statement would carry for the same saved secret:
the flat `{host, path_prefix, location}` for a single-destination API key
(`path_prefix` is `""` when absent), `{origin}` for a single login origin, or
the extended `{rules, location}` and `{origins}` forms. The accepted local-program statement is
`ck-secret-local-use-statement/v2`, with the local v1 shape. Local v2 accepts
both sudo and SSH signing; the SSH sample keeps v1's `program: "ssh"`,
`use: "ssh_sign"`, `target`, `key`, `command` and `workdir`, and has no `secret`,
`expects`, `undoable` or `purpose`. All fleet versions add `mode: "fleet"`, omit
`asking_member_id`, and name the issuing vault as
`member_id: "fed-computer:<32 lowercase hex>"`. The suffix is the issuing
computer's Connected Devices static-key fingerprint, not its machine ID. Fleet statements may list only
`once` and `session` in v4 `durations`; local v2 sudo and SSH offer exactly
`["once"]`. Other durations are filing refusals. Legacy versions keep their
existing duration rules, including `hour` for v1 SSH.

Readers declare `clientFeatures: ["secret-use-approval",
"secret-use-envelope"]`. The served `secretUse.computer` names the issuing
computer by matching its fingerprint against the Connected Devices local and
paired rows. The normal v4 and local v2 examples name `Study computer`; the
unmatched example falls back to `Unknown computer ‹33333333›`.

## Files

- `v4-filing.json`, `v4-get.json`, `local-v2-filing.json` and
  `local-v2-get.json`: accepted filings and their served computer names.
- `unmatched-member-get.json`: a member's fingerprint is absent from the
  Connected Devices rows, even though a paired row has those digits as its
  machine ID. The card displays the unknown name and omits `machine_id`.
- `local-v2-ssh-filing.json` and `local-v2-ssh-get.json`: an SSH signing statement
  with `durations: ["once"]`, naming Fonso agent `Cedar` and rendered like the
  v1 SSH card plus `secretUse.computer`.
- `v4-answer.json` and `local-v2-answer.json`: paired phone answers for agent-secret
  `session` and local sudo `once`; both use the consent-key fingerprint and
  exact duration-based expiry. The corresponding `*-requester-get.json` files
  return the signed bytes.
- `local-v2-ssh-answer.json` and `local-v2-ssh-requester-get.json`: the paired
  phone's signed `once` answer, with a 64-hex consent-key fingerprint and
  `grant_expires_at_ms` exactly 600,000 ms after issuance, and the requester's
  subsequent read of the exact envelope and signature.
- `local-v2-ssh-fleet-durations-refusal.json`: vault-filed SSH statements with
  `["once", "session"]` and `["session"]` are refused without storing a card.
- `v4-filing-refusals.json`, `local-v2-filing-refusals.json` and
  `local-v2-ssh-filing-refusals.json`: missing `mode`, present
  `asking_member_id`, and malformed `member_id` cases for each version. The v4
  file also refuses `permanent`, and the SSH file refuses `hour`, at filing.
- `older-reader-list.json`, `older-reader-get.json` and
  `older-reader-answer.json`: a reader without `secret-use-envelope` gets an
  empty list, `elicitation_not_found`, and
  `elicitation_secret_use_envelope_required`, respectively. Its answer does not
  settle the card.
- `v4-flat-host-*`, `v4-flat-prefix-*` and `v4-flat-login-*` (`filing`, `get`,
  `answer` and `requester-get`): v4 statements with the flat `use` of an exact
  host with `path_prefix: ""`, an exact host with a prefix and a header
  location, and a single login origin, answered `session`, `once` and `once`.
- `v4-flat-filing-refusals.json`: flat forms v4 still refuses, a flat API key
  on a `site_login` secret, `{origin}` on an `agent_api_key` secret, and a
  wildcard in a flat host.
- `vault-worker-filing.json`, `vault-worker-get.json` and
  `vault-worker-resend.json`: the issuing vault files a worker's fleet card from
  `reserved:claustrum` with its request id as `dedup_key`; the operator read
  names the agent (`Cedar`) and the worker title in `subject`; the resend
  returns the same card id.
- `vault-filing-refusals.json`: a forwarded-mode statement from the vault's
  route refuses `elicitation_requester_refused`, and a `dedup_key` from AFT
  refuses `elicitation_invalid_request`.
- `v4-unsigned-answer.json` and `v4-unsigned-get.json`: a v4 `allow` with
  `envelope_b64url` and no `signature_b64url` refuses
  `elicitation_invalid_answer`, and the operator's follow-up read shows the
  card still `pending`.
- `paired-phone-v4-decline.json` and `paired-desktop-v4-decline.json`: the
  production phone (`fed-phone:`) and paired Desktop (`fed-app:`) each answer
  with only `elicitationId`, `choiceId: "decline"` and the two reader features.
  Each file contains the answer and the vault's subsequent requester read.
- `paired-desktop-v4-allow.json`: the paired Desktop answers `allow` with a
  signed envelope, like the paired phone in `v4-answer.json`.
- `aft-fleet-filing-refusal.json` and `cerebellum-fleet-filing-refusal.json`:
  a v4 fleet filing from each requester refuses `elicitation_requester_refused`
  without storing a card.
- `aft-fleet-local-v2-filing-refusal.json`: a local v2 sudo filing with
  `mode: "fleet"` from AFT also refuses `elicitation_requester_refused` without
  storing a card.
- `local-desktop-v4-*` and `local-desktop-local-v2-*`: fleet cards that this
  computer's vault files from `reserved:claustrum` (a v4 agent-secret statement
  and a local v2 sudo statement with `durations: ["once"]`), answered on this
  computer's trusted Desktop route: unscoped, non-federated, and stamped
  `operator_app: alfonso-desktop` by the daemon. Each prefix has `list.json`
  and `get.json` reads with `clientFeatures: ["secret-use-approval",
  "secret-use-envelope"]`; `allow.json` and `decline.json`, choice-only answers
  on two cards; `allow-requester-get.json` and `decline-requester-get.json`,
  the vault's reads of each answered card; `envelope-refusal.json`, an `allow`
  carrying `envelope_b64url`, refused `invalid_params` as an extra member; and
  `signature-refusal.json`, an `allow` carrying `envelope_b64url` and
  `signature_b64url`, refused `elicitation_invalid_answer` because only a
  paired phone or Desktop can sign. Both refusals leave both cards pending.

## Changes since the `secret-use-fleet-statements-v1` tag

The tagged corpus contained the v4 agent-secret and local v2 sudo filing, read
and signed-answer samples.

- Add the `local-v2-ssh-*` filing, operator read, signed answer, requester read
  and filing-refusal samples for SSH signing with `durations: ["once"]`.
- Restrict fleet statement durations to `once` and `session`. The v4 samples now
  offer only those two values, `v4-filing-refusals.json` adds `permanent`, and
  the SSH refusals add `hour`; legacy v1 SSH still accepts `hour`.
- `SHA256SUMS` records the new and changed vector and README digests.

## Changes since the `secret-use-fleet-statements-v1.1` tag

To be tagged `secret-use-fleet-statements-v1.2`. Every v1.1 JSON file is
unchanged.

- v4 accepts the flat `use` forms the vault writes for a single-destination
  secret, not only the extended forms. Add the `v4-flat-host-*`,
  `v4-flat-prefix-*` and `v4-flat-login-*` samples and
  `v4-flat-filing-refusals.json`.
- The issuing vault files fleet `secret_use` cards from `reserved:claustrum`,
  with an optional `dedup_key` and a subject naming the statement's agent. Add
  the `vault-worker-*` samples and `vault-filing-refusals.json`.
- `SHA256SUMS` records the new files and this README.

## Changes since the `secret-use-fleet-statements-v1.2` tag

To be tagged `secret-use-fleet-statements-v1.3`. Every v1.2 JSON file is
unchanged.

- An `allow` whose envelope covers a fleet statement requires both
  `envelope_b64url` and `signature_b64url`. Without the signature the vault
  cannot verify the answer and grants nothing, so Approvals refuses it and the
  card stays pending. Add `v4-unsigned-answer.json` and `v4-unsigned-get.json`.
- `SHA256SUMS` records the new files and this README.

## Changes since the `secret-use-fleet-statements-v1.3` tag

To be tagged `secret-use-fleet-statements-v1.4`. Every v1.3 JSON file is
unchanged.

- A fleet card that this computer's vault filed and that this computer's
  trusted Desktop answers stays unsigned. The Desktop first asks the vault to
  authorize an `allow` through the vault's operator route, then sends
  `consent.answer` with only `elicitationId`, `choiceId` and `clientFeatures`.
  Approvals records `answeredSurface: "operator_app"` with no `answeredDevice`
  and no envelope, and the vault's read carries no `secret_use_answer`,
  envelope or signature. An envelope on this route is refused
  `invalid_params` as an extra member; a signature, with or without the
  envelope, is refused `elicitation_invalid_answer`. Add the
  `local-desktop-v4-*` and `local-desktop-local-v2-*` samples.
- `SHA256SUMS` records the new files and this README.

## Changes since the `secret-use-fleet-statements-v1.5` tag

To be tagged `secret-use-fleet-statements-v1.6`. A present `agent_id: null`
means there is no Fonso agent to name. These defensive samples show the subject
as Credential Vault without `subject.agentId`. An absent `agent_id` remains
unreadable; it is not equivalent to null.

Added:

- `null-agent-v4-filing.json`, `null-agent-v4-get.json`,
  `null-agent-v4-allow.json`, `null-agent-v4-requester-get.json`, and
  `null-agent-v4-decline.json`: a v4 API-key request, a signed paired-phone
  `once` allow and a separate local Desktop choice-only decline.
- `null-agent-local-v2-sudo-filing.json`, `null-agent-local-v2-sudo-get.json`,
  `null-agent-local-v2-sudo-allow.json`, and
  `null-agent-local-v2-sudo-requester-get.json`: a local sudo request and a
  local Desktop choice-only allow.
- `null-agent-local-v2-ssh-filing.json`, `null-agent-local-v2-ssh-get.json`,
  `null-agent-local-v2-ssh-allow.json`, and
  `null-agent-local-v2-ssh-requester-get.json`: an SSH signing request and a
  signed paired-phone `once` allow (corrected since v1.6).
- `null-agent-mixed-filing-refusal.json`: a two-item card mixing null and named
  agents is refused with `elicitation_invalid_request`.

Updated `README.md` and `SHA256SUMS`; existing JSON files are unchanged.

## Changes since the `secret-use-fleet-statements-v1.6` tag

To be tagged `secret-use-fleet-statements-v1.7`. The v1.6 SSH null-agent
samples were wrong: they offered `session`, which the vault never files. Fleet
local-program statements, both sudo and SSH, offer only `once`.

Re-recorded with `durations: ["once"]` and a signed paired-phone `once` allow:

- `null-agent-local-v2-ssh-filing.json`
- `null-agent-local-v2-ssh-get.json`
- `null-agent-local-v2-ssh-allow.json`
- `null-agent-local-v2-ssh-requester-get.json`

Added `local-v2-ssh-fleet-durations-refusal.json`. Updated `README.md` and
`SHA256SUMS`.

## Changes since the `secret-use-fleet-statements-v1.7` tag

To be tagged `secret-use-fleet-statements-v1.8`. The six `local-v2-ssh-*`
filing, get, answer, requester-get, filing-refusals and fleet-durations-refusal
files now name the calling Fonso, the normal case for vault-filed fleet cards.
Only `null-agent-*` files carry a null statement agent; they are defensive
samples, Decline-only in the apps, and no live route files them. Updated
`SHA256SUMS`.

## Changes since the `secret-use-fleet-statements-v1.8` tag

To be tagged `secret-use-fleet-statements-v1.9`. Re-recorded the fleet samples
with distinct Connected Devices fingerprints and machine IDs. The statement's
`member_id` is the federation member, not the machine ID; Approvals looks it up
by fingerprint. `secretUse.computer` now contains the full `member_id`, optional
`machine_id` from the matched row, fingerprint `short_id`, `name`, `name_source`
and `clash`. Added `unmatched-member-get.json`, where the unknown computer has
`name_source: "unknown"` and no `machine_id`. Regenerated `SHA256SUMS`.

## Changes since the `secret-use-fleet-statements-v1.4` tag

To be tagged `secret-use-fleet-statements-v1.5`. Every fleet card's sender is
`reserved:claustrum`, with the statement's request ID as `dedup_key` and the
subject resolved from the statement's agent. Approvals refuses fleet filings
from AFT and Cerebellum, which still file forwarded-mode statements.

Re-recorded with the vault's route:

- `v4-filing.json`, `v4-get.json`, `v4-answer.json`, `v4-requester-get.json`
- `local-v2-filing.json`, `local-v2-get.json`, `local-v2-answer.json`,
  `local-v2-requester-get.json`
- `local-v2-ssh-filing.json`, `local-v2-ssh-get.json`, `local-v2-ssh-answer.json`,
  `local-v2-ssh-requester-get.json`
- `v4-flat-host-filing.json`, `v4-flat-host-get.json`, `v4-flat-host-answer.json`,
  `v4-flat-host-requester-get.json`
- `v4-flat-prefix-filing.json`, `v4-flat-prefix-get.json`,
  `v4-flat-prefix-answer.json`, `v4-flat-prefix-requester-get.json`
- `v4-flat-login-filing.json`, `v4-flat-login-get.json`,
  `v4-flat-login-answer.json`, `v4-flat-login-requester-get.json`
- `v4-unsigned-get.json`

Added `paired-phone-v4-decline.json`, `paired-desktop-v4-decline.json`,
`paired-desktop-v4-allow.json`, `aft-fleet-filing-refusal.json`,
`cerebellum-fleet-filing-refusal.json` and `aft-fleet-local-v2-filing-refusal.json`.
Updated `README.md` and `SHA256SUMS`. Existing refusals retain their codes.

Regenerate all JSON files, or append `--check` to compare without writing:

```sh
cargo run --locked -p cingulate-vectors --example generate_secret_use_fleet_statement_vectors
cargo run --locked -p cingulate-vectors --example generate_secret_use_fleet_statement_vectors -- --check
```

`SHA256SUMS` covers `README.md` and every generated JSON file, in filename order;
it does not cover itself. Do not edit generated records by hand.
