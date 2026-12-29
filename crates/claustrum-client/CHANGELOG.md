# Changelog

## 0.28.0 (not published yet)

- `ClaustrumCredentialResolver::new` and `with_live_consumer_identity` warn at
  compile time when the `consumer` feature is on. Modules should use `with_consumer`:
  the old connection fails vault calls with Settings protection on. The old calls
  remain available for programs outside CortexKit modules, which lack a module connection.

## 0.27.1

- The first call after a restart of the vault no longer fails on a `with_consumer`
  resolver. The restart ends the route, and the client noticed it only at the next call.
  Every call that the client doesn't repeat by itself returned "credential SDK connection
  failed" once: the scoped reads (`get_scoped`, `list_scoped`, `status_scoped`),
  `module_secret_*`, `seal` and policy tokens. They now open a new route first. Nothing is
  sent twice: the ended route is noticed before the request leaves.

## 0.27.0

- **Breaking for struct literals:** `ListedCredential` adds `same_key: Option<String>`.
  Compare two present references to identify the same shared key or sign-in on
  different computers. `None` means unknown. Never match by name instead.
  A reference identifies the current item, not the value, account or permission.

## 0.26.0

- **Removed:** the readers of the old signed bot policy, `policy_active()`, `policy_watch()`,
  `ActivePolicy` and `decode_policy_active_reply`. Vault 0.7.0 no longer has the operations
  behind them and answers `unknown_method`. Bots get their permissions from approval cards.
- New `ScopedWatchOutcome::next_action()`: what to do after a scoped watch has ended, as a
  `WatchAction`. It judges a refusal by its class: a `Transient` one, such as
  `grant_revocations_pending`, may pass without a person and gives `RetryLater`, every other
  one gives `Stop`. `WatchAction::after_refusal(&error)` answers the same for a refused list.
  How long a `Transient` refusal lasts is not promised: pause longer each time, and look at
  `ck health` if it goes on.
- New `WatchTracker::refusal(&error)` for callers with their own subscription, and
  `decode_watch_refusal(&body)` for the final reply that it judges. `refused()` and
  `list_result(false)` still always give `Stop`, so a caller that used them for a passing
  refusal stopped for good.
- Both go by the class that the vault sent, as the TypeScript client does. The error's own
  `class` still calls every `not_found` and `auth_required` final.
- A watch that is refused with `not_found` before its first notice is confirmed with one
  `list_scoped`. A vault without room for another watch answers the same, and now ends as
  `NotAccepting` instead of `Refused`.
- A watch always reports why it ended. The confirming `list_scoped` had no time limit and
  overlooked a closed route on a connection made with `new`, so `next()` and `closed()` could
  wait forever. It now has the 10 seconds of every call, and both cases are `TransportLost`.
  Other calls of such a resolver also notice a closed route at once, not after 10 seconds.
- An answer that can't be read now ends a watch the same way in both client libraries, as
  `InvalidResponse` with the action `Stop`. **Two endings changed:** a confirming list that
  isn't JSON was `TransportLost`, and a refusal without a code or with an unknown class was
  `Refused`. If you match on the outcomes yourself, treat `InvalidResponse` as stop and report.
- Calls through one `with_consumer` resolver no longer wait for each other's answers. They
  overlap as far as the route's credit allows. A resolver made with `new` still sends one
  call at a time. No call is repeated that wasn't repeated before.
- A call that its caller drops in the middle of a reply no longer spoils the next call of a
  resolver made with `new`: the next call opens a new connection.
- Decoding a reply no longer copies its result.
- `ListedCredential` carries `charge_allowance: Option<ChargeAllowance>`: the monthly free
  allowance (`amount` and `unit`, both text) of a key that is billed per use. A change of it
  already woke `auth.watch_scoped`, but the listing did not show it. `None` when a person
  set none, and from older vaults. The vault doesn't count use or apply the credit. Code
  that builds a `ListedCredential` field by field must now set the member, hence a minor
  release.
- `ListedCredential` carries `shared_copy: Option<bool>`: `Some(true)` when another computer
  holds the login. Prefer a local login for the same account so it works even when the other
  computer is off. `None` on every other row and on all rows from older vaults. Like
  `charge_allowance`, it is one more member to set.

## 0.25.0

For Agent Coordination, which seals phone alerts. The new operations need a vault that
announces `push-psk/v1`.

- `SealRequest` has a new member `phone: Option<SealPhone>`: the phone's fingerprint and
  the id of its secret. With it the vault seals the alert with that secret as well. `None`
  sends exactly the request of 0.24. Code that builds a `SealRequest` must now set the
  member, hence a minor release.
- `CredentialResolver::push_sender_keys`, `push_sender_key_next` and
  `push_sender_key_retire` list the keys for phone alerts, ask for the next one and retire
  an old one. The matching `decode_push_sender_key*_reply` functions need no transport.
  Listing retries as `public_key` does. The other two make one attempt: after a lost
  answer, list the keys before asking for the next one again. The trait methods have
  default bodies that answer unavailable.
- `CredentialResolverError::refusal()` names a refusal that a caller answers in its own
  way, as the new enum `VaultRefusal`: `PushSecretUnknown` (seal without `phone` instead)
  and `PushKeyInUse` (the newest key can't be retired). It is `None` for every other
  error. The class, `code()` and text of errors are unchanged.

## 0.24.0

- `ListedCredential` carries `signed_in_at_ms`: when a person's sign-in was last saved.
  A token renewal keeps it, so a changed value means that the person signed in again.
  `None` when unknown, which includes copies, keys and older vaults. Code that builds
  the struct field by field must now set it.
- `scopes` also describes MCP sign-ins: what the server granted, not what was
  requested. `None` means unknown, never "nothing".

## 0.23.1

- Handshake I/O errors, timeouts and early EOF now report `Transport` with the
  failed handshake stage; these failures no longer tell callers to reauthenticate.
  Invalid server proofs, daemon identity mismatches, invalid client proofs and
  short connection keys remain `AuthRequired`.
- Oversized or undecodable handshake messages report `InvalidResponse`, outbound
  handshake encoding failures report `Permanent`, and random-source failures
  report `Unavailable`: none is evidence that the caller must reauthenticate.
- The README asks modules to read the launch nonce at startup: the daemon hands it
  over only briefly after launch, and a missed read stays failed until restart.

## 0.23.0

- `ListedCredential` and `ResolvedCredential` carry `person_id`: for a ChatGPT
  sign-in, the person behind the seat. `account_id` stays the workspace, so two
  seats in one ChatGPT Business workspace share `account_id` and differ in
  `person_id`. `None` means the vault has not established the person yet, never
  "same person". Claude sign-ins carry it as before.
- `ListedCredential` carries `charge_basis` (`MeteredApi`, `SubscriptionIncluded`
  or `Unknown`) and `charge_basis_source` (`Override`, `Plan`, `Method` or
  `Unknown`). An absent or unfamiliar value decodes as `Unknown`.
- `ListedCredential` carries `scopes`: the granted OAuth scopes of a Google
  Workspace or Slack login. Other logins and older vaults omit it.
- `CredentialResolver::account_identity` reads this computer's enrolled
  CortexKit account id (an `account_identity` grant; it mints no token), with the
  transport-independent `decode_account_identity_reply`. The trait method has a
  default body that answers unavailable.
- The new public struct fields break struct literals, hence a minor release.

## 0.22.3

- The `consumer` feature accepts `subc-client-rs` 0.51 and 0.52 as well
  (`>=0.47.3, <0.53`), so a module on the 0.52 SDK keeps one copy of it.
  No API change.

## 0.22.2

- `CredentialResolverError::retry_after_ms()` exposes the vault's backoff hint
  for `credential.installation_token` refusals that carry `retry_after_ms`.
  The recorded `rate_limited` refusal carries 60000 ms. A missing, negative or
  non-integer hint decodes to `None`, never to an `InvalidResponse`; every
  other error also reports `None`.

## 0.22.1

- Adds `ClaustrumCredentialResolver::installation_token` for single-repository
  GitHub App clone tokens. The returned `InstallationToken` redacts and zeroizes
  its `Secret<String>` token and exposes the expiry, repositories and permissions.
- Adds the transport-independent `decode_installation_token_reply`. Vault refusals
  preserve their `credential.installation_token` code and class, including permanent
  caller/grant `not_found`, authentication, scope, rate-limit and store failures.

## 0.22.0

- `ResolvedCredential` carries `project_id`: the Google Cloud Code project the
  vault discovered for an Antigravity login, when known.
- Scoped listing rows carry `resource`: the exact server address a remote MCP
  login signs in to. Older vaults and other logins omit it.
- Both are new public struct fields, so struct literals must add them.

## 0.21.0

- `AuthScheme` now has `Key`, `Token`, `Basic` (the `Key `, `Token `, and
  `Basic ` prefixes to the stored value) and `Other(String)`.
  Update exhaustive matches and clone rather than copy the enum. An unknown
  scheme no longer rejects a served credential, but callers must not use it to
  construct an auth header. Scoped listings still do not expose auth descriptors.

## 0.20.3

- Accepts `subc-client-rs` 0.50 as well (`>=0.47.3, <0.51`), so a module on 0.50
  can pass its own `SubcConsumer` to this client. No API change.

## 0.20.2

- Accepts the `subc-protocol` 0.40, `subc-transport` 0.20 and `subc-client-rs` 0.49
  line as well as the older one. No API change.

## 0.20.1

- Accepts `subc-client-rs` 0.48 as well as 0.47 (`>=0.47.3, <0.49`), so a module on
  0.48 can pass its own `SubcConsumer` to this client. No API change.

## 0.20.0

- `ListedCredential` gains `token_ends_at_ms: Option<i64>`: the end of a local
  long-lived token (a 1-year Claude login), in Unix milliseconds. The vault sends it
  only for rows the caller may read or list; refreshing logins, remote copies and
  older vaults omit it. A new public field, so code that builds `ListedCredential`
  with a struct literal needs `..Default::default()`.

## 0.19.0

- Uses `subc-client-rs` 0.47 (at least 0.47.1) and `subc-transport` 0.19.
  `subc-protocol` stays on 0.39. This moves off `subc-transport` 0.18.5 and
  0.18.6, patch releases that changed the protocol line and are to be yanked.
  Callers of `with_consumer` must use the same SDK line. There are no client
  API changes.

## 0.18.0

- Uses the subc 0.39 line (`subc-protocol` 0.39 and `subc-client-rs` 0.46).
  Callers of `with_consumer` must use the same SDK line. There are no other
  client API changes.

## 0.17.3

- On SDK-backed routes, daemon `route_busy` refusals that prove non-delivery
  are `Transient`. The client does not reopen the route or replay the request.
  Watch starts still use the SDK's deadline-bounded resend for verified busy
  refusals.
- An SDK deadline waiting for route credit is also `Transient` when the SDK
  reports that it never sent the request. If the public resolver's own
  10-second deadline expires first, the error is still `Transport`.

## 0.17.2

- The `consumer` feature uses `subc-client-rs` 0.43.0 and follows its route-death
  verdict. Retrying calls still reopen and resend once; held watches report
  route death as transport loss. Callers of `with_consumer` need the same SDK line.

## 0.17.1

- 0.17.0 treated `unknown_channel` and `stale_route_epoch` on an open route as
  permanent failures. For retrying calls, 0.17.1 restores the 0.16 behavior:
  reopen the route and resend once. Held watches report these errors as
  transport loss.

## 0.17.0

- The `consumer` feature now uses `subc-client-rs` 0.42.1, which supports call
  keepalives. Callers of `ClaustrumCredentialResolver::with_consumer` must use
  the same SDK version so their `SubcConsumer` type matches.

## 0.16.0

- `ListedCredential::org_id` exposes the organization learned for an API key. An
  older vault can omit the field. An invalid value makes only that row
  undecodable; other rows remain available.

For earlier releases, see the Changes section in [README.md](README.md#changes).
