# Changelog

## 0.29.1

- Accepts `@cortexkit/subc-client` 0.30, so a host that uses 0.30 shares one copy with it.
  Nothing else changed.

## 0.29.0

- `listScoped` rows can carry `sameKey` for a shared key or sign-in. A malformed
  reference makes only that row undecodable. Older vaults omit the field.

## 0.28.0

- **Removed:** the readers of the old signed bot policy, `policyActive()`, `ActivePolicy` and
  `PolicyWatch`. Vault 0.7.0 no longer has the operations behind them and answers
  `unknown_method`. Bots get their permissions from approval cards.
- New `scopedWatchNext(outcome)`: what to do after a `watchScoped` watch has ended (`reopen`,
  `reopen_after_pause`, `reconnect`, `poll` or `stop`). It judges a refusal by its class.
  `grant_revocations_pending` is `transient` and may pass without a person, but the README's
  example stopped for good on every refusal. If you copied that loop, use the helper. How
  long it lasts is not promised: pause longer each time, and look at `ck health` if it goes
  on.
- A watch reads the vault's final reply. A refusal after notices now ends the watch as
  `refused` with its error at once; before, it was `ended` and only a second watch found it.
  The confirming `listScoped` read is made only when the ending gives no clear reason.
- An answer that can't be read now ends a watch the same way in both client libraries: the
  promise `closed` rejects with `ScopedWatchError('invalid_response')`, which means stop and
  report. Before, a broken final reply looked like an ordinary end (`ended` or
  `not_accepting`), a confirming list that isn't JSON looked like `transport_lost`, and a
  refusal with a `class` that this client doesn't know looked like a passing one. **If your
  loop opens a new watch whenever `closed` rejects, make it stop for this error.**
- A watch that ends without a notice is confirmed with the `enrollmentToken` it was opened
  with, also when the caller has changed its options object since.
- `listScoped` rows (`ScopedInventoryRow`) carry optional `chargeAllowance`: the monthly
  free allowance (`amount` and `unit`, both text) of a key that is billed per use. A change
  of it already woke `watchScoped`, but the rows did not show it. Absent when a person set
  none, and from older vaults. The vault doesn't count use or apply the credit.
- `listScoped` rows carry optional `sharedCopy`: `true` when another computer holds the
  login. Prefer a local login for the same account so it works even when the other computer
  is off. Absent on every other row and on all rows from older vaults.
- A connection that is lost again shortly after a reconnect is repaired at once. Before, the
  client reconnected at most once a minute, so calls kept failing although the vault was
  back. Now only reconnects in a row without an answer from the vault are spaced out, by
  1 second at first and by at most 60 seconds. A notice, a final reply or the confirming
  list of a watch counts as an answer too.

## 0.27.3

- `listScoped` rows carry optional `signedInAtMs`: when a person's sign-in was last
  saved. A token renewal keeps it, so a changed value means that the person signed in
  again. Absent when unknown, which includes copies, keys and older vaults.
- `scopes` also describes MCP sign-ins: what the server granted, not what was requested.
  Absent means unknown, never "nothing".
- Documentation of `enrollPoll`: after a lost reply, poll again with the same input.
  Vault 0.6.0 answers with a new token for 10 minutes.

## 0.27.2

- `ScopedInventoryRow` and `ServedCredential` carry optional `personId`: for a
  ChatGPT sign-in, the person behind the seat. `accountId` stays the workspace,
  so two seats in one ChatGPT Business workspace share `accountId` and differ in
  `personId`. An absent `personId` means the vault has not established the
  person yet, never "same person". It is validated like `orgId`.
- No other type changed since 0.27.1, and the new member is optional.

## 0.27.1

- Accept `@cortexkit/subc-client` 0.29 (`>=0.26.11 <0.30.0`). This client only
  calls the vault's management surface, so 0.29's local refusal of `call()` on
  tool-provider routes doesn't affect it. Tested against 0.26.11 and 0.29.0.
- `listScoped` rows (`ScopedInventoryRow`) carry `chargeBasis`
  (`metered_api`, `subscription_included` or `unknown`) and `chargeBasisSource`
  (`override`, `plan`, `method` or `unknown`). Both are **required** members of
  the type: code that builds rows or mocks the type must now set them. Rows from
  vaults that omit the fields decode as `unknown`.
- `listScoped` rows carry optional `scopes`: the granted OAuth scopes of a Google
  Workspace or Slack login.
- These two entries were missing when 0.27.1 was published, and the required
  members should have made it a minor release.

## 0.27.0

- `listScoped` rows carry optional `resource`: the exact server address a remote
  MCP login signs in to. Older vaults and other logins omit it.
- `getScoped` results already carried `projectId` for Antigravity logins; it is
  now pinned against the vault's own replies.

## 0.26.0

- Served credential auth descriptors recognize `key`, `token`, and `basic`
  (the `Key `, `Token `, and `Basic ` prefixes to the stored value).
  Unknown strings decode as `{ other: string }` instead of rejecting
  the response. Update exhaustive checks and do not use `other` to construct
  an auth header. Scoped listings still do not expose auth descriptors.

## 0.25.0

- `listScoped` rows carry optional `tokenEndsAtMs`: the end of a local long-lived
  token (a 1-year Claude login), in Unix milliseconds. The vault sends it only for rows
  the caller may read or list; refreshing logins, remote copies and older vaults omit
  it. Dates outside JavaScript's safe integer range may be rounded.

## 0.24.0

- Support `@cortexkit/subc-client` `>=0.26.11 <0.29.0`, so consumers can share one
  SDK on the 0.26, 0.27, or 0.28 line. A 0.28 `route_dead` subscription end still
  reports `transport_lost` from a watch with the original error.
- `listScoped` keeps healthy rows and reports each dropped malformed row in
  `undecodableRows`, identified by id or zero-based row index and error code.
  This includes malformed `orgId` and invalid `auth_method` values on gateway
  rows. A malformed listing envelope still fails the whole call.
- A malformed success reply is non-retryable (`invalid_response`, `permanent`,
  `gone`). A reply with a malformed `result.error` is treated as an error rather
  than decoded as success; malformed errors and unknown classes stay transient.
- The SUBC SDK's retry classifier now decides whether a coded terminal transport
  refusal is retryable. Non-retryable refusals are `permanent`/`gone` and do not
  reconnect; they are not verdicts about a credential.
- `reportUsageScoped` does not resend a quota reading if its receipt is lost.
- `detectClaustrumConnection` reports the SDK's protocol version after the SDK
  validates the connection file, avoiding a race with connection-file replacement.
- The README now marks the client as alpha and recommends pinning an exact version.

## 0.23.0

- `listScoped` exposes the learned API-key organization as optional `orgId`.
  Older vaults can omit it; a malformed value rejects the listing as `invalid_response`.

## 0.22.0

- Route opens omit `project_root` from the default identity. This prevents
  `invalid_project_root` when the subc daemon cannot resolve the caller's working
  directory or private state directory.
  [Refs openai-auth#288](https://github.com/cortexkit/openai-auth/issues/288).
- **Breaking:** The `projectRoot` option is removed; stop passing it to
  `ClaustrumClient.connect`. Use `storeIdentity(storagePath)` with no project-root
  argument. An explicit `identity` still passes through unchanged.
- Require `@cortexkit/subc-client` ^0.26.8.

## 0.21.0

A vault without login conditions lists no `condition` and answers both new
calls `unknown_method`.

- `listScoped` exposes an optional `condition` with `reason` and `sinceMs`.
  Future reason strings decode without an update to the client.
- `reportCondition` and `clearCondition` let a reader record or clear a login
  condition. The client does not resend either call if the reply is lost, since
  the vault may already have committed the change.

## 0.20.0

- `listScoped` exposes optional `planTierSinceMs`, the operator-supplied effective
  start of a plan. Consumers use it when present and fall back to
  `planTierObservedAtMs` otherwise. Present values must be non-negative integers.

## 0.19.0

Never published to npm; these changes first shipped in 0.20.0.

- `listScoped` accepts `gateway` as the fifth `authMethod` value. Other unknown
  values still refuse rather than silently dropping a row.
- `getScoped` and `getScopedBytes` expose optional `baseUrl` and `headers` gateway
  settings. A present `base_url` must be a string and `headers` a string-to-string
  object; null and malformed values refuse. Older vaults and ordinary credentials
  may omit both fields. `hosts` preserves bracketed IPv6 loopback strings.

## 0.18.0

- `enrollPropose` takes an optional `requestedGrants`: up to four `read` or `list`
  grants, each on one exact credential id or one category, for example
  `{ selector: { category: 'llm-provider' }, operation: 'read' }`. The person sees
  them when approving the program, and one approval applies them, with no separate
  grant step. Re-proposing keeps the first request's list; it cannot widen it. It
  needs a vault built from claustrum commit b720df20 or later, the build that added
  one-step plugin approval. An older vault refuses the field as
  `invalid_params`, and the client never drops it for you: retry without it only if
  that is what you want, since malformed grants are refused with the same code.
- `listScoped` rows may carry `provider` (the vault's service name for the key, not
  a routing provider id), `incarnation` (changes when a credential id is re-created,
  so an old login is never mistaken for a new one under the same id) and
  `planTierObservedAtMs` (when the current plan tier was first seen). Each is absent
  when the vault does not send it.

## 0.17.0

- `enrollPropose` takes an optional `displayName`, a name the person sees and
  approves for the program (for example "Claude sign-in for Pi"). It is sent as
  `display_name` only when given. It needs claustrum 94b5c9a6 or newer; an older
  vault refuses the field as `invalid_params`, so omit it there. The vault refuses
  a name that is empty, longer than 40 characters, or contains control,
  bidirectional or zero-width characters, rather than shortening it.

## 0.16.0

- Export `newEnrollmentSecret()` to mint a 32-byte request secret and its
  decoded-byte SHA-256 hash, and `enrollmentSecretHash()` to hash a persisted
  secret while enforcing exactly 64 lowercase hex characters.
- Require `@cortexkit/subc-client` ^0.24.0 for negotiated FIFO request/watch
  windows and deadline-bounded retries of daemon-origin `route_busy` refusals.
  Older daemons retain the SDK's previous behavior. The client adds no busy retry.
- Raise the `@cortexkit/store` minimum to ^0.2.3.

## 0.15.0

### Breaking changes

Removed the OpenCode handle-file API, which was only used by the deleted
OpenCode custody plugin. The replacement `claustrum-auth` OpenCode/Pi plugin uses
enrollment instead and does not use this API.

Removed public exports:

- `defaultHandleFilePath`
- `readHandleFile`
- `handleFileRevision`
- `parseHandleFile`
- `HandleFileValidationError`
- `HANDLE_FILE_CONTRACT`
- `credentialIdMatchesProvider`
- `identifierIsValid`
- `HandleAccount`
- `HandleFileIo`
- `HandleProvider`
- `OpenCodeHandleFileV1`
- `writeHandleFileLocked`
- `withManifestLock`
- `manifestLockQuarantinePrefix`
- `MANIFEST_LOCK`
- `ManifestHandleAccount`
- `ManifestHandleFile`
- `ManifestHandleProvider`
- `ManifestLockError`
- `ManifestLockErrorCode`

The handle-file modules and their implementation factory `createManifestLock`
have also been removed. Transport, scoped operations, byte APIs, enrollment,
and credential error APIs are unchanged.
