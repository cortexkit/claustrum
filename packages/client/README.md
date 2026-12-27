# @cortexkit/claustrum-client

> [!WARNING]
> **Alpha.** @cortexkit/claustrum-client is in early development and is not yet released for general use.
> Breaking changes will happen between versions, including changes to its settings,
> stored data and interfaces. Pin an exact version if you depend on it.

Policy-free TypeScript transport for the Claustrum credential vault. Consumers own
credential caching, refresh, account scheduling, and retry policy.

## Wire contract callers depend on

• The daemon records a durable anomaly alarm after 64 fetches in 60 seconds or
  16 distinct handles on one connection. It still serves those requests. Timed-out
  gets count, and the detector resets on reconnect. Use one warm attempt per
  account per tick and apply per-handle backoff after transient failures.
• `credential.get` is bimodal: resident records return in microseconds, while an
  expiry-skew refresh can take seconds. Request paths should peek cached state,
  not call `get` speculatively.
• `permanent` with `not_found` means the handle is unknown OR revoked — uniform refusal
  by design (the vault cannot enumerate which). Treat it as gone either way; the
  prior record, if any, is kept.
• `auth_required` means the record is latched and needs reauthentication.
• `statusCredential` on an unknown or revoked handle RESOLVES, it does not throw: it
  returns `ready: false, lastErrorCode: 'not_found'` with `recordVersion`, `credentialId`
  and `stalePending` absent. Since 0.5.0 `CredentialStatus.recordVersion` is optional for
  that reason; handle `undefined` rather than defaulting it to a number, which would read
  as a version older than every real one.
• Unknown server error classes are bounded to `transient`; callers must retry them
  rather than treating a forward-compatible class as permanent. A malformed success
  reply is not retryable. The end of a [watch](#watching-for-changes) is stricter: a class
  that this client doesn't know stops it, because nobody can say when it would pass.
• Account pools use the refresh adapter from `list_scoped` plus opaque `accountId`.
  Use `recordVersion` to invalidate cached material, never as part of a pool key:
  a token refresh must not split one account into a new pool.
• For a coded terminal transport refusal, the SDK decides whether retry can help.
  A refusal the SDK will not retry is `permanent` with action `gone`. This is not a
  verdict about a credential; stop retrying and surface the code. `unknown_method`
  means the vault does not implement the operation. For `watchScoped` it resolves
  `closed` as `unsupported`, a signal to fall back to polling `listScoped`.
• Since 0.13.0, when a terminal transport failure makes the client reconnect and the
  reconnect or the retried call then fails, the error carries the ORIGINAL call's code
  and class. Earlier versions threw the reconnect's error instead, usually
  `transport_error`, hiding the original call's code.
• Compare two present `sameKey` references to recognize the same shared key or
  sign-in across computers. This identifies the current item, not its value,
  account or permissions. A missing reference means unknown; never match by name.
• `listScoped` rows always carry `providerIds` (a required field since 0.6.0, so code
  that builds rows by hand, such as test fixtures, must set it). An empty array means
  no provider ids are set. Since 0.6.2 a daemon too old to send the field decodes the
  same way, so a newer client still lists against an older daemon. `authMethod` stays
  optional.
• Since 0.10.0 `listScoped` also returns `grants` (how many grants the caller holds)
  and `grantTuples` (`{ selectorKind, selector, operation }` per grant). They tell two
  empty listings apart: `rows: []` with `grants === 0` means the caller has no grant;
  `rows: []` with `grants > 0` means it holds a grant that currently reaches no
  credential, usually a category no credential carries yet (the operator's fix is
  `ck auth set-category`, or `ck auth reclassify --from-registry` for credentials created
  before categories existed). Both are `undefined` against a vault too old to send
  them; treat that as unknown, not as zero. A malformed listing envelope refuses the
  reply. A malformed credential row does not: `undecodableRows` names dropped rows
  while `rows` still contains the healthy ones.
• Since 0.14.0, `reportUsageScoped({ credentialId, reading, enrollmentToken? })`
  sends fire-and-forget quota readings. `accepted` means queued, never that the
  usage-processing module applied the reading. The client does not resend a
  reading after a lost receipt. Coalesce per credential and never await it on a
  request path.
  The client leaves reading validation to the vault, which refuses top-level
  `credentialId` and `vouched` keys and compact JSON readings over 15,360 bytes with
  `invalid_params`.

The client sends `consumerIdentity: null` for every managed request so inherited
launch identity cannot impersonate a supervising host. Nonce possession, not process
ancestry, is the authority boundary: environment variables and an inheritable nonce
descriptor can reach helpers unless scrubbed or closed. Helpers using other clients
must explicitly omit route identity (for subc-client, `consumerIdentity: null`) when
they should be anonymous; process ancestry alone does not enforce isolation.

**Changed in 0.11.0:** the client depends on `@cortexkit/subc-client` ^0.22.0 (was
^0.16.0). A host that also uses subc-client must move to the 0.22 line, so both share one
copy. One behaviour reaches callers: while the vault is restarting or refusing route
opens as retryable, a call now keeps retrying for up to 90 s (paced, with jitter) instead
of 30 s. Give every vault call on a latency-sensitive path its own timeout.

**Changed in 0.16.0:** the dependency is now `@cortexkit/subc-client` ^0.24.0.
The SDK negotiates FIFO request/watch windows and retries only daemon-origin
`route_busy` refusals within the request deadline. Claustrum adds no busy retry;
older daemons keep the SDK's previous behavior.

**Changed in 0.22.0:** The client requires `@cortexkit/subc-client` ^0.26.8 and
omits `project_root` from the default route identity. The daemon no longer has
to resolve the caller's working directory or private state directory. Stop
passing `projectRoot` to `ClaustrumClient.connect`. Keep passing `storagePath`
to distinguish stores: the client hashes the canonical storage path to set the
route session ID. If you call `storeIdentity` directly, use `storeIdentity(storagePath)`.
An explicit `identity` is sent unchanged.

## Reading credential material

The wire payload is opaque bytes. `getCredential(handle, minTtlMs?)` and
`getScoped({ credentialId, enrollmentToken?, minTtlMs? })` keep their text results
(`ServedCredential.material: string`) and require valid UTF-8. They refuse a
non-UTF-8 payload with `invalid_response`; this does not mean the stored credential
is corrupt.

Use `getCredentialBytes(handle, minTtlMs?)` or
`getScopedBytes({ credentialId, enrollmentToken?, minTtlMs? })` for binary cookies
or any material that may not be UTF-8. Both return `ServedCredentialBytes`, with
`material: Uint8Array` preserving every payload byte and the same metadata, grant
checks, and TTL semantics as their text counterparts. Neither byte method performs
text decoding.

## Reporting login conditions

A `listScoped` row can have `condition: { reason, sinceMs }`. It is separate from
the login's `state`. Treat `reason` as an open string: new vaults may report
reasons this client does not know. The scoped row does not carry an action link.

- `reportCondition({ credentialId, recordVersion, reason, providerStatus, actionUrl?, enrollmentToken? })`
  resolves without a value when the vault accepts the report, including when a
  version mismatch leaves the condition unchanged. A refusal rejects with the
  vault's error code.
- `clearCondition({ credentialId, recordVersion, enrollmentToken? })` returns
  `true` if it removed a condition and `false` if there was no condition to
  remove or the version did not match. A refusal rejects with the vault's error
  code.

An older vault rejects both methods with `unknown_method`. If a reply is lost,
the call rejects with the transport error and the client does not resend it: the
vault may already have committed the write. Read `listScoped` to see the current
condition rather than assuming the write failed.

## Watching for changes

Since 0.12.0, `client.watchScoped(onNotice, { enrollmentToken? })` holds an
`auth.watch_scoped` request on a dedicated route. It returns `{ stop(), closed }`.
`stop()` is idempotent and resolves `closed` as `{ kind: 'stopped' }`. Notices have
exactly `{ kind: 'changed', epoch, seq, view, keys }`; malformed notices reject
`closed` with `ScopedWatchError` (`code: 'invalid_notice'`). Callback exceptions
also reject it (`callback_failed`); async callbacks must handle their own rejection.
Sequence gaps and new epochs are delivered, not silently filtered.

**The caller owns reconnecting and re-subscribing.** Read `listScoped` on connect.
On every notice, re-read if `view` differs from the last listing actually read,
`epoch` is new, or `seq` skipped. Notices are sheddable hints, not an event journal.
`keys` matters only to consumers that announce vault-held public keys: re-read
those keys when that digest changes, independently of the inventory view.

**`scopedWatchNext(outcome)` says what to do after a watch has ended.** It judges a refusal
by its class: `transient` may pass without a person, `permanent` and `auth_required` need
one. The original error stays in `outcome.error`.

Nobody can promise how long a `transient` refusal lasts. `grant_revocations_pending` often
clears within seconds, but it stays for as long as the vault can't read the delayed
removals. So make each pause longer than the last, up to a limit such as a minute, and start
again with a short pause after a notice. If it goes on for minutes, tell the person to run
`ck health`.

| `closed` outcome | `scopedWatchNext` | Caller action |
| --- | --- | --- |
| `ended` (the vault closed the watch after notices) | `reopen` | Re-read and open one new watch. |
| `refused`, with a `transient` `error`, such as `grant_revocations_pending` | `reopen_after_pause` | Pause, longer each time, re-read and open a new watch. |
| `refused`, with any other `error` | `stop` | Stop. Never open again for that refusal. |
| `not_accepting` (no notice, but `listScoped` answers) | `reopen_after_pause` | The vault is stopping or has no room for another watch. Pause, re-read and open a new watch, never in a tight loop. |
| `transport_lost`, with the original SDK `error` (including `route_closed`) | `reconnect` | Reconnect, re-read, then open a new watch. |
| `unsupported` (`unknown_method`) | `poll` | Fall back to polling `listScoped`. |
| `stopped` | `stop` | You called `stop()`. |
| `closed` rejects with `ScopedWatchError` | none, there is no outcome | Stop and report the error. A new watch or connection would meet the same bytes or the same bug. |

The client reads the vault's final reply, so a revocation in the middle of a watch is
`refused` at once. An ending before the first notice can be unclear: a stream end without a
reply, or `not_found`, which a vault without room for another watch also answers. Only then
the client makes exactly one `listScoped` read with the same enrollment token: its refusal
becomes `refused`, its success becomes `not_accepting`. There is no automatic retry or
reconnection in that read. If it gets no answer in time, or the connection is lost under it,
the watch is `transport_lost`.

An answer that can't be read rejects `closed` with `ScopedWatchError('invalid_response')`:
a final reply or list that isn't JSON, a final reply without a refusal, a refusal without a
`code` or with a `class` that this client doesn't know, or a malformed list. The Rust client
draws the same line, except that it accepts a list whose `view` is empty or whose grants are
malformed.

```ts
let client = await ClaustrumClient.connect(connectionOptions)
for (;;) {
  let outcome: ScopedWatchOutcome
  try { outcome = await followOnce(client, token) }
  catch (error) {
    if (!(error instanceof ClaustrumCredentialError)) throw error // unreadable answer, own bug
    outcome = { kind: 'refused', error } // a refused list is judged like a refused watch
  }
  const next = scopedWatchNext(outcome)
  if (next === 'reopen') continue // one new watch per close, never hidden retries
  if (next === 'reopen_after_pause') { await callerBackoff(); continue } // longer each time
  if (next === 'reconnect') {
    client.close()
    client = await ClaustrumClient.connect(connectionOptions)
    continue
  }
  if (next === 'poll') await pollScopedInventory(client, token)
  if (outcome.kind === 'refused') reportRefusal(outcome.error)
  break
}

async function followOnce(client: ClaustrumClient, token?: string): Promise<ScopedWatchOutcome> {
  let lastView = (await client.listScoped(token)).view // read on every connect/reopen
  let epoch: string | undefined
  let seq = 0
  let reads = Promise.resolve()
  let readError: unknown
  const watch = client.watchScoped((notice) => {
    const discontinuity = notice.epoch !== epoch || notice.seq !== seq + 1
    epoch = notice.epoch
    seq = notice.seq
    reads = reads.then(async () => {
      if (discontinuity || notice.view !== lastView) {
        const listing = await client.listScoped(token)
        lastView = listing.view // acknowledge the digest actually read, not the hint
        useInventory(listing)
      }
    }).catch((error) => { readError = error; watch.stop() })
    // Key-announcing callers separately compare notice.keys and re-read held keys.
  }, { enrollmentToken: token })
  const outcome = await watch.closed
  await reads
  if (readError) throw readError
  return outcome
}
```

## Enrollment

`enrollPropose` accepts an optional `displayName`, for example
`{ name: 'consumer', requestSecretHash, displayName: 'Claude sign-in for Pi' }`.
The person sees and approves the proposed label, or replaces it during approval.
This option needs a vault build with enrollment display-name support; an older
vault refuses the `display_name` field as `invalid_params`. Omit `displayName`
for compatibility with older vaults.

Use `newEnrollmentSecret()` to prepare an enrollment proposal. It generates 32
random bytes as exactly 64 lowercase hex characters, plus `requestSecretHash`:
the lowercase hex SHA-256 of the **32 decoded bytes**, not of the UTF-8 hex text.
`enrollmentSecretHash(requestSecret)` recomputes the hash of a persisted secret
and refuses anything other than exactly 64 lowercase hex characters.

```ts
import { ClaustrumClient, newEnrollmentSecret } from '@cortexkit/claustrum-client'

const client = await ClaustrumClient.connect()
const { requestSecret, requestSecretHash } = newEnrollmentSecret()
// Persist the secret privately before proposing so a crash can recover the poll.
await persistRequestSecret(requestSecret)
const { requestId } = await client.enrollPropose({ name: 'consumer', requestSecretHash })
await persistRequestId(requestId)
// After operator approval, poll with the original secret, not its hash.
const outcome = await client.enrollPoll({ requestId, requestSecret })
```

The persistence functions above are caller-provided. Re-proposing the same name
with the same persisted secret/hash recovers the request id after a lost reply.
Only `pending` means poll again. A person may take an hour to answer, and longer if the
desktop asks a second time, so poll until the reply changes rather than for a fixed time.
An approved outcome returns the token once, so
persist it with `writeEnrollmentTokenFile` before using it. Never log the request
secret or token.

## Private files and Windows support

Enrollment tokens support Windows as well as Unix. The client uses
`@cortexkit/store` 0.2.3 or newer: exclusive private creation
protects files before any secret bytes are written, and atomic replacement keeps
that protection. Unix files use mode 0600 and new directories use 0700. On Windows,
the store's `@cortexkit/private-files` native module creates owner-only ACLs and the
async path check verifies real security descriptors, not Node's emulated mode bits
or an AppData-location heuristic. Existing directories are checked, not silently
repaired. Unsupported filesystems or unavailable native modules refuse the operation.
Windows requires supported local, ACL-persisting drives; UNC/network paths and
reparse points are refused. Windows ACL enforcement can only be qualified in CI,
not by passing Unix tests locally.

**Changed in 0.9.0:** Unix ancestors must now be owned by the current effective user
or root. A foreign-owned ancestor is refused even at mode 0755; a non-root-owned
sticky ancestor is also refused. Put the files under a folder you own. Root-owned
sticky directories such as `/tmp` remain usable when the immediate child is your
own non-group/world-writable directory. The Debian user-private-group exception is
preserved: an owned, non-sticky group-writable directory (including a 0775
`~/.config` under umask 0002) is accepted only when local `/etc/passwd` and
`/etc/group` prove the effective group contains no other users.

## Testing a consumer of this client

Two things on a developer box silently satisfy what a consumer's test is trying to
prove. Each was found by a consumer shipping green and failing elsewhere.

• **A connection file at the default path is a host fact, not a fixture.** If the vault
  runs on the machine, `detectClaustrumConnection` finds it whether or not a test set it
  up, so a suite can pass on the daemon's real socket and fail anywhere without one.
  Force it absent (`CLAUSTRUM_SUBC_CONNECTION=/nonexistent/x.json`, and clear
  `XDG_RUNTIME_DIR`) and prove the suite still passes.
• **A bare `bun` run is not an oracle for module resolution.** The Bun CLI auto-installs
  a public dependency it cannot resolve; a compiled binary does not. All readings below
  are bun 1.3.14, same module, no `node_modules` — a toolchain behaviour with no version
  attached reads as permanent, and this one is a moving target by construction.

  ```
  bun run m.mjs / bun -e
      resolves, with or without a package.json in scope, from any cwd,
      on a cold install cache

  bun build --compile, static import
      error: Could not resolve: "X". Maybe you need to "bun install"?
      NO BINARY PRODUCED

  bun build --compile, dynamic import of a disk module
      builds; fails in the consumer's process at import:
      ERR_MODULE_NOT_FOUND Cannot find package 'X'
  ```

  Both compiled shapes matter and they fail at opposite ends. A bare dependency the
  compiler can see is refused early and loudly, before any artifact exists. One it cannot
  see — a plugin or a path-imported client loaded at runtime — survives the build and
  fails at import inside the host, which is exactly where a credential client cannot
  afford to fail. Since this client's consumers are daemons and plugins, exercise
  resolution under a compiled loader or the real host, never a bare CLI run.

  On macOS, sign the compiled probe (`codesign --force --sign -`) before trusting its
  result: a freshly linked unsigned binary is SIGKILLed, and `rc=137` with empty stderr
  reads as a resolution failure while being a signature one.

The shape is the same in both: the producing machine supplies the thing under test.
A passing check on it is evidence only when the ambient supply is removed first.
