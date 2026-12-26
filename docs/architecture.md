# Architecture

claustrum is a credential vault that runs as a module under the CortexKit supervisor
(`subc`). It holds OAuth tokens, API keys, session cookies, DSNs and private keys
encrypted at rest, refreshes OAuth credentials before they expire, and serves each
consumer only what it is entitled to. One custody home means one refresher per OAuth
grant, so two processes can never race each other into a provider's token-reuse
detection.

This document describes the parts, how data moves between them, and the rules that
are easy to break. The consumer-facing wire surface is specified in
[the wire contract](wire-contract-v1.md); day-to-day operation is in
[the operator runbook](operator-runbook.md).

## 1. The parts

| part | path | what it is |
|---|---|---|
| `claustrum-model` | `crates/claustrum-model` | Credential records, the canonical OAuth credential, the encryption envelope, credential ids, provider plan observations, and formats and validation for secrets used by a Fonso (your long-lived AI partner). No storage or network dependencies. |
| `claustrum-providers` | `crates/claustrum-providers` | Provider catalog, bounded refresh adapters, OAuth and device login flows, provider plan detection, HTTP transport, APNs provider-token minting and submission, and Bedrock. Depends on the model, not the store. |
| `credentials-core` | `crates/credentials-core` | Custody logic, wire-agnostic: master-key resolution, the encrypted store and its migrations, the refresh engine, the audit chain, enrollment, Ed25519 signing, and X25519 KEM keys. It re-exports the model types and provider adapters and never speaks the supervisor protocol. |
| `ck-claustrum` | `crates/claustrum-daemon` | The daemon. Registers with the supervisor as the reserved `claustrum` management surface and serves the read surface (`read_surface.rs`), the authenticated admin surface (`admin_surface.rs`) and the health probe. Per-connection rate limits live in `limiter.rs`. |
| `ck-auth` | `crates/claustrum-cli` | The operator CLI, run as `ck auth <verb>`. It is the only write surface an operator uses: login, import, put, grants, handles, enrollment, audit. Helpers live in `src/cli_support/`. It never depends on the daemon's crate, so a change in one doesn't rebuild the other. |
| `claustrum-outbound` | `crates/claustrum-outbound` | What the daemon and the CLI share: the client with which the vault calls other modules, the sign-in exchanges, and small shared values such as the data directory rule and the backup descriptor. |
| `credentials-module` | `crates/credentials-module` | The package that ships both programs. Each is one call into its library (`src/bin/`). It also holds the integration tests, which start the programs, and the recorded samples. |
| `cortexkit-claustrum-client` | `crates/claustrum-client` | The Rust client for supervised modules. |
| `cortexkit-recovery-file` | `crates/recovery-file` | The recovery key and its 24 words, the file a passkey opens, and the answer an app sends for a phone recovery card. No storage, network or clock. `credentials-core` uses it for its own formats, and apps outside this repository build on it. |
| `@cortexkit/claustrum-client` | `packages/client` | The TypeScript client. Both clients live here so their decoders are tested against the producer's own serialized replies. |
| `ck_key_verify` | `crates/credentials-core/src/bin/` | Feature-gated, read-only operator tool for checking the master key. |

The two programs share one data directory, `<data_home>/cortexkit/claustrum/`, which
holds `store.db` (SQLite, WAL mode), the lease file, the non-secret `key-source`
record, and the backup descriptor `engram-catalog.json`.

The supervisor only routes: it carries request and reply bytes on a route channel and
never holds, opens, decrypts or parses a credential. Credentials are pulled on demand by
consumers and are never pushed at module registration.

## 2. Records

A credential is a `VaultRecord` keyed by an operator-chosen id of the form
`<method>:<provider>[:<label>]`, for example `oauth:anthropic` or `apikey:deepseek:work`.
The id is a label: nothing routes on it, and the record's kind and refresh adapter are
stored fields rather than parsed from it.

Kinds (`CredentialKind` in `crates/credentials-core/src/record.rs`) are a closed set:
`Oauth`, `ApiKey`, `Dsn`, `Cookie`, `Opaque`, `SigningKey`, `KemKey`. The consumer-facing
payload is opaque bytes; the rest of the record (canonical OAuth fields, refresh
adapter, expiry, identity) is vault-internal.

Lifecycle states (`RecordState`) are a closed set:

| state | meaning | health effect |
|---|---|---|
| `active` | served | none |
| `needs_reauth` | the provider refused the credential, or a report latched it. The computer's clock alone never writes it (see [Refreshing](#refreshing-a-credential)) | `degraded` |
| `corrupt` | the record failed to decrypt or parse and is quarantined | `degraded` |
| `retired` | an operator stopped it on purpose with `ck auth logout` | none |

`needs_reauth` and `retired` refuse reads identically (`needs_reauth`, class
`auth_required`): to a consumer both mean "not served until an operator acts". Only the
health arithmetic and the operator's `list`/`status` output tell them apart.
Transitions: `logout` moves `active` or `needs_reauth` to `retired`; `login --replace` and
`reactivate` move `needs_reauth` or `retired` back to `active`; `reactivate` refuses
`corrupt`, except for a token key whose stored fields still open; `remove` deletes the row.

`record_version` increases on every write and every refresh of one row. It is the
change cursor consumers join on, and it is bound into the encryption (section 4).
Learned API-key organization ids are stored outside the sealed record, bound to its version and incarnation.

## 3. Data flow

### Boot

The daemon's boot is a gate, in this order: resolve the master key, open and migrate
the encrypted store, reconcile any refresh intents a crash left behind, and only then
accept reads. A `get` is never served while a crash-left intent is unresolved.

The daemon never bootstraps. Only `ck auth bootstrap` creates a key, so a vault whose
data directory moved finds no key for its new scope and refuses to serve rather than
coming up empty.

A binary refuses to open a store whose schema is newer than its own migration chain.
[`newest_migration_version()`](../crates/credentials-core/src/store_migrations.rs)
derives the schema version from that chain.

### Reading a credential

```
consumer ──route.open(ManagementSurface, "claustrum")──▶ subc ──route.bind(principal)──▶ ck-claustrum
         ──credential.get { handle }─────────────────────────────────────────────────▶ resolve handle
                                                                                         refresh if stale
         ◀─{ payload, expires_at_ms, record_version, identity… }──────────────────────── serve
```

A consumer authorizes in one of three ways, described in full in
[the wire contract, section 2](wire-contract-v1.md#2-addressing):

- **A capability handle** (`ckh_…`), a bearer token minted by `ck auth mint-handle`. The
  vault stores only its hash.
- **A supervised module principal**, `reserved:<module>`, stamped by the supervisor at
  route bind when the module presents the launch nonce it was spawned with.
- **An enrollment token**, `enrolled:<name>`, minted by the vault to a host-launched
  consumer after an operator approves its name.

Principals reach credentials through grants. A grant names a principal, a selector
(`exact` id, `category`, or `audience`), and one operation: `read`, `sign`, `open`,
`list`, `deposit`, `account_token`, `seal`, `policy_token`, or `installation_token`.
No operation implies another. `seal`, `policy_token`, and `installation_token`
take exact selectors only.

For GitHub bot tokens the exact caller grant is necessary but not sufficient. The
vault also checks the approved fleet permission for the stored App, its Fonso,
the repository and the action’s published vocabulary digest. It repeats that
check in the transaction that releases a fresh or cached token.

### Refreshing a credential

Refresh is owned by the vault; consumers never refresh or write back. The refresh
engine (`crates/credentials-core/src/engine.rs`) runs this state machine:

1. Durably write a `refresh_intent` (credential id, hash of the old refresh token,
   lease epoch) before calling the provider.
2. Call the provider through the record's refresh adapter and stage the result in
   memory.
3. In one fenced transaction, write the new tokens, bump `record_version`, and clear
   the intent.
4. Only after that commit does a `get` see the new payload.

Concurrent `get`s needing a refresh of the same credential share one upstream call
(single-flight per credential id, `concurrent_gets_single_flight_one_upstream_call`).

If the provider answers the renewal with 429 (too many requests) and its adapter returns
that as a passing failure (`Status(429, _)`), the vault doesn't ask it again for that stored
version of the login until the time in its `Retry-After`, at most an hour, or for 30 seconds
if it names none. Reads that need a new token meanwhile get the same retryable `refresh_failed` without a request or an intent; a token that needs no
renewal is served as usual. The pause is kept in memory only. No other failure of a running
vault starts one: after a lost or unreadable reply nobody knows whether the provider used up
the refresh token
(`a_rate_limited_login_is_renewed_again_only_at_the_time_the_provider_named`,
`no_other_failed_renewal_starts_a_pause`). An MCP server's 429 that says `invalid_grant`
ends the login instead (`a_429_that_ends_the_login_still_ends_it`).

On boot, a surviving intent means the process died mid-exchange and the provider may
or may not have rotated the token. Reconciliation treats this like a reply that got lost
while the vault was running: it clears the intent and leaves the login `active`. The next
read that needs a new token renews once, and only the provider's clear refusal ends the
login. Trying costs nothing: if the provider had already rotated the token, only the lost
reply held the new one, and the login is dead either way. If it hadn't, the login goes on
without a new sign-in. Reconciliation itself never calls a rotating refresh endpoint
(`engine_tests::an_interrupted_renewal_is_tried_once_more_and_only_the_provider_ends_the_login`,
`kill9_between_response_and_commit_leaves_the_login_to_the_next_read`, which SIGKILLs the real
helper process between the provider response and the commit). Two cases are decided at the
start. If the adapter can check a login without renewing it, the check decides. If the stored
refresh token isn't the one that the intent names, something wrote the record without
clearing the intent, and the login becomes `needs_reauth`.

An interrupted renewal starts the same 30-second pause as a 429 without `Retry-After`, counted
from the time when that renewal began. So a vault that is restarted again and again, and dies
in each renewal, doesn't flood the provider
(`starts_that_each_die_in_the_renewal_ask_the_provider_every_30_seconds_at_most`).

A login that can't be renewed and has a known end (Devin, DigitalOcean, an MCP login without
a refresh token) is refused with `needs_reauth` once the computer's clock has passed that end.
Nothing is written, because the clock may be wrong; when it is right again, the login works
as before. The lists, the health report, `ck doctor` and the login's copies on other computers
compare the end with the clock in the same way (`health::state_by_clock`).

The same intent gate applies without a restart: reads first check for an intent
without taking the per-credential lock. Fresh reads with no intent serve without
that lock. Reads that observe an intent or need a refresh take the lock, reread the
record and recheck the intent, with one exception. A token served to another computer
that ends within 22 minutes is renewed early, in the background
(`RefreshEngine::renew_ahead`). While that renewal runs, its intent is known to be its
own, and a read that needs no refresh is served the stored token at once
(`a_read_during_an_early_renewal_gets_the_old_token_at_once`). If a failed commit
leaves an intent after the previous holder exits, the credential is unservable (`needs_reauth`), even when its stored
access token is still fresh. The engine does not repeat the rotating exchange or
overwrite the unresolved intent. Boot reconciliation uses the rules above; an
operator replacement can also clear the intent by atomically installing new material.

There are 13 adapters, one per provider family the vault can refresh: `anthropic`,
`antigravity`, `cursor`, `devin`, `digitalocean`, `github_app`, `github_copilot`,
`google` (which also serves Gmail logins), `kimi`, `meta`, `openai`, `snowflake` and
`xai`, each in `crates/claustrum-providers/src/refresh_adapters/` with conformance tests
over recorded HTTP fixtures. Adding an adapter is a contract change: the count in this
paragraph is checked against the tree by
`refresh_adapters::documented_count_tests::the_documented_adapter_count_matches_the_tree`.
Every provider host an adapter or catalog entry contacts is listed in
[`endpoint-hosts.txt`](endpoint-hosts.txt), which `scripts/endpoint-hosts.py` regenerates
and diffs.

### Writing

There is exactly one writer at a time, enforced by an epoch-checked single-writer lease.
Every durable write runs inside a transaction that re-reads the store's fence epoch and
refuses if a newer writer has taken the lease. A writer that loses the fence latches
permanently (`store::tests::fenced_out_never_clears_on_a_later_successful_write`): having
lost it once means another writer holds authority.

While the daemon runs it holds the lease, so `ck auth` sends write operations to it over
the route plane. Each admin operation is authorized by two gates
(`crates/claustrum-daemon/src/admin_surface.rs`):

- **Gate 1, provenance:** the bind's supervisor-stamped principal must be `direct`. This
  removes the accidental consumer class; it is not the security boundary.
- **Gate 2, the authority:** the caller MACs the exact operation bytes with a key derived
  from the master key, over a single-use nonce. The daemon verifies before it parses or
  executes. A captured tag cannot authorize a second execution
  (`replay_of_a_valid_tag_is_refused_nonce_claimed`) or a different operation.

When no daemon is reachable, `ck auth` takes the lease itself and writes directly, with
the same audit chain and the same master-key requirement. `bootstrap` and
`rotate-master-key` are always offline.

Every deposit is create-only unless the caller asks to replace: a blind write to an
existing id is refused, a compare-and-set write with the wrong expected hash is refused
and changes nothing, and any overwrite of an existing id raises an audit alarm
(`create_only_rejects_blind_overwrite`, `cas_mismatch_rejected_and_record_unchanged`,
`admin_overwrite_raises_audit_alarm_row`, all in
`crates/credentials-core/tests/security_conformance.rs`).

## 4. Encryption and the master key

Each record is sealed individually with XChaCha20-Poly1305 under the 32-byte master key,
with a fresh 192-bit random nonce per seal. The additional authenticated data binds the
key id, the credential id and the `record_version`, so moving ciphertext to another
id or pairing it with a different version fails authentication
(`envelope::tests::wrong_binding_record_version_fails_decrypt`,
`envelope::tests::wrong_binding_credential_id_fails_decrypt`). The decoder bounds-checks
every field and never panics on arbitrary bytes
(`envelope::tests::decoder_never_panics_on_arbitrary_bytes`, a property test).

The envelope does not independently detect restoring older ciphertext together with
its matching identity and version, including a whole-store snapshot restore. Peers
that remember a higher key version can detect key rollback separately; that check is
not a general record-freshness guarantee.

The cryptographic domain separators are listed in
[`domain-separators.txt`](domain-separators.txt). They keep the pre-rename
`cortexkit-credentials` spelling on purpose: they are hashed or authenticated into stored
data, so changing one makes every existing vault unreadable. `scripts/endpoint-hosts.py`
refuses an unreviewed change to that list.

The master key lives in one recorded backend, named in `<data_dir>/key-source`:
`keychain` (macOS), `credential-manager` (Windows), `secret-service`, `system-credential` or
`password` (Linux; `password` is a file sealed with a password, `resolver/password.rs`), or
`file:<absolute path>` for an operator-held key file outside the data directory. A key
file inside the data directory is refused (`resolver::tests::key_under_data_dir_is_rejected`).
A new vault on Linux takes the first of its two ways that passes a trial
(`resolver::choice`). `system-credential` is a file that `systemd-creds --user` encrypted, in
the folder `<data_dir>-key` beside the data directory, so that a copy of the data directory
alone never holds both the records and the key (`resolver::key_folder`).
Native stores keep a current and a next slot, so rotation re-wraps every record and the
sealed audit key in one transaction and a crash at any cut point reopens under whichever
key matches (`crash_after_rewrap_resolves_to_next_and_never_bricks` and its siblings in
`crates/credentials-core/tests/rotate_crash_cut.rs`).

A corrupt or undecryptable record is quarantined alone and the vault keeps serving every
other credential (`fail_closed_corrupt_envelope_quarantines_not_panics`). A missing or
locked master key is the typed `vault_locked` error, never a panic. The resolver checks the
resolved key's fingerprint against the store's expected `key_id` before any record is
decrypted, for every backend, so a wrong key fails closed as `vault_locked`
(`resolver::tests::wrong_key_id_is_mismatch_and_vault_locked`) rather than as a cascade of
decrypt failures.

Secret bytes are never logged or printed. Token, key and payload types render as redacted
placeholders (`secret::tests::a_secret_is_unprintable_and_serialises_transparently`,
`oauth::tests::debug_redacts_tokens`), and every output site in the daemon is enumerated by a
test, so a new one that could emit credential bytes must be reviewed
(`tests::every_daemon_output_site_is_enumerated`).

## 5. Audit and diagnostics

Every durable mutation appends an entry to `audit_log`, an HMAC chain keyed by an audit
key that is itself sealed under the master key. Each entry binds its predecessor, so an
interior edit, reorder or insert fails verification (`audit::tests::tampered_entry_breaks_chain`).

Stored credentials and seal plaintext use a keyed fingerprint in `audit_log.payload_hash`, not plain
SHA-256: the fingerprint key is HMAC-SHA256 of the stable audit key and the fixed
`cortexkit-credentials/audit-payload-key/v1` domain label; the fingerprint is
HMAC-SHA256 of the payload under that derived key. This prevents a database copy
from becoming an offline verifier for plaintext guesses. Sign rows retain plain
SHA-256 because the signed bytes are published with the signature, allowing anyone
to compare published bytes with the audit row. Other public commitments, including
`admin.approval` artifact hashes, remain plain so external comparisons still work.
Existing rows are never rewritten: older confidential rows can retain unkeyed hashes,
and the chain verifies both representations without interpreting their digest strings.

The chain does not detect truncation on its own: deleting a suffix leaves a shorter chain
that still verifies. The daemon therefore publishes the global chain tip (`auditSeq` and
`auditTipMac`) in its health snapshot so an external witness can record it. The MAC
matters as much as the sequence: a truncation followed by fresh appends returns the
sequence to an old value, and only the MAC at that sequence differs
(`store::tests::audit_tip_pair_exposes_tail_truncation_with_reused_sequence`).

The chain takes transitions only. Observations (provider refusals, consumer reports,
scoped refusals, first use of a grant) go to `auth_events`, a separate table that is not
tamper-evident. Identical consecutive observations share a row with a count and time range;
each credential keeps its newest 64 ordinary rows plus its first-use markers. Both tables'
vocabularies are listed in [the operator runbook](operator-runbook.md#the-four-diagnostic-string-vocabularies).

## 6. Health

The supervisor probes the daemon's health, which reports a snapshot recomputed every
5 seconds off the probe path:

| status | meaning |
|---|---|
| `ok` | the store is readable, the lease is held, and every record is `active` or `retired` |
| `degraded` | serving, but at least one credential is `needs_reauth` or `corrupt` |
| `failing` | the store is unreadable, this daemon lost write authority to a newer instance, or the health refresher stalled |

A degraded vault still serves every healthy credential. When the store is unreadable the
snapshot omits its counts rather than reporting zeros, so an outage cannot be plotted as
an empty vault.

## 7. Process hardening

On Linux both binaries make themselves non-dumpable before reading arguments or
credentials, which blocks same-user ptrace, `/proc/<pid>/mem` reads and core dumps. On
Windows both replace their process DACL so same-user processes get only query, synchronize
and terminate rights. On macOS the hardened-runtime signature does this job. Each binary
refuses to start if hardening fails (`crates/credentials-module/tests/process_hardening.rs`).
A process holding `SeDebugPrivilege` or root still gets in; this is defence in depth, not
a boundary.

Windows file custody (owner-only DACLs on every secret file the vault writes) is
inventoried in [Windows file custody](windows-file-custody.md).

## 8. Rules that bite

- **An unknown handle and a revoked handle are one answer.** Both return `not_found`,
  class `permanent`, with no credential id
  (`tests::unknown_and_revoked_get_handles_refuse_without_disclosing_a_credential_id`).
  Scoped refusals are uniform the same way
  (`tests::scoped_get_uncovered_and_unknown_ids_have_identical_wire_bodies`,
  `tests::scoped_status_unknown_and_no_grant_are_indistinguishable_on_the_wire`). So no
  refusal licenses a consumer to destroy its own configuration.
- **Reads are bounded per connection.** A handle is at least 128 bits of randomness, so it
  cannot be guessed. `credential.get_many` takes at most 8 handles (`GET_MANY_MAX` in
  `crates/claustrum-daemon/src/limiter.rs`). A connection that reaches 64 fetches in 60
  seconds, or 16 distinct handles, raises a durable
  `fetch_rate_anomaly` alarm; the requests are still served, so the alarm detects a sweep
  rather than blocking it.
- **Handles survive repair.** `login --replace` and `put --replace` bump `record_version`
  without touching the handles table, so a held handle keeps resolving to the new secret.
  `invalidate`, `logout` and explicit revocation are the only ways a handle stops working.
- **A consumer report marks a token stale; it does not kill the credential.** A 401 at the
  current version on a refreshable credential forces a refresh on the next `get`; only the
  provider's `invalid_grant` latches `needs_reauth`
  (`engine_tests::report_stale_then_invalid_grant_latches_needs_reauth`). A report naming a
  superseded version is a no-op. Static credentials latch immediately.
- **`status` is a cursor and `get` is the authority.** `ready` tracks the state verdict and
  `record_version` tracks material; `reactivate` moves the first without the second.
- **A restart of this daemon is silent on the route plane.** A consumer reusing a binding
  from before the restart has its frames dropped without an error, so every long-lived
  consumer must impose a per-call deadline and rebind on expiry
  ([wire contract, section 9](wire-contract-v1.md#9-a-daemon-restart-is-silent-so-impose-a-per-call-deadline)).
- **The private half of a signing or KEM key never leaves the vault.** `get` refuses those
  kinds; `credential.sign`, `credential.open` and `credential.seal` exercise them in place
  (`tests::scoped_get_reveals_signing_kind_only_after_read_grant`). `credential.seal`
  returns only HPKE output and writes one audit row per call before replying; no
  operation returns a raw Diffie-Hellman value or a derived key.
- **Copy the data directory, never `store.db` alone, and never beside the live one.** See
  [the operator runbook](operator-runbook.md#reading-the-store-directly).

## 9. What this does not defend against

The threat model, including what is out of scope, is in [SECURITY.md](../SECURITY.md).
