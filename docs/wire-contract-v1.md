# claustrum wire contract v1 — the consumer's reference

This document describes the read surface the `ck-claustrum` daemon serves today. Where a
claim is pinned by a test, the test is named, and those cannot drift silently. Where it
is not, treat it as documentation and check the source if it is load-bearing for you.

Consumers in other repositories branch on the values below, and a consumer cannot vendor
a `.rs` file, so this is the canonical statement of them.

**What this is not:** the parts and invariants behind this surface are in
[the architecture](architecture.md), and the threat model is in
[SECURITY.md](../SECURITY.md). This document is the surface, not the argument.

---

## 1. The four error classes

Every credential refusal body carries `class` alongside `code`, normally nested under
`result.error`. `credential.get_many` instead puts refusals in `results[i].error`
(§ 2); transport `Error` frames carry no class (§ 1a).
**Branch on `class`, never on `code`** — codes are added as new
conditions are distinguished; the class set is a contract with an announcement
obligation attached (`error_class_wire_strings_match_pinned_set` in `read_surface.rs`
fails loudly if the set changes, and its failure message names the obligation).

| class | means | your remedy |
|---|---|---|
| `transient` | a temporary failure — provider error, or the master key was momentarily unresolvable | retry with backoff |
| `permanent` | no retry can succeed without out-of-band action | refuse, account for it, **and preserve client state** |
| `auth_required` | a human must re-authenticate, or an operator must `ck auth reactivate` | surface an auth prompt; do not retry automatically |
| `context_overflow` | your request exceeded a bound | **reduce and retry — never wait and retry** |

Two of those remedies are worth stating in full because getting them wrong is expensive:

**`permanent` does not license destroying client state.** A revoked handle and an
unknown handle are one observation — both answer `not_found`/`permanent`, deliberately,
so a caller cannot probe which handles exist. Consequently a `permanent` refusal cannot
distinguish "this credential is gone" from "you typed it wrong", and a consumer that
reaps its configuration on `permanent` turns a typo into a self-sustaining outage.

**`context_overflow` is a request bound, not a wait.** Backing off and retrying an
oversized request re-spends the same budget forever. For `ttl_unsatisfiable` specifically
the vault has already performed a real upstream token exchange to prove your `min_ttl_ms`
cannot be met; retrying unchanged buys another one against the provider's mint budget.

### Codes you will see

| code | class | condition |
|---|---|---|
| `not_found` | permanent | unknown handle, revoked handle, or an id no grant covers — indistinguishable by design |
| `kind_not_gettable` | permanent | `credential.get` on a `SigningKey`; use `credential.sign` or `credential.public_key` |
| `kind_not_signable` | permanent | `credential.sign` on a record that is not a `SigningKey`; also `credential.public_key`, `credential.seal` or `credential.open` on a token key |
| `reserved_payload_prefix` | permanent | Authorized `credential.sign` on `signing:fleet-record:*` with decoded bytes beginning with ASCII `ck-vault-hub/`, or other bytes that pass protocol validation but do not begin with ASCII `ck-fleet-record/v1` followed by LF (`0x0a`) |
| `kind_not_openable` | permanent | authorized `credential.open` on a record that is neither a `KemKey` nor a token key |
| `bus_seal_info_domain` | permanent | authorized bus-seal open with a missing, wrong or bare caller-specific `info` prefix |
| `open_failed` | permanent | KEM payload or HPKE opening failed; all crypto faults have the same reply |
| `open_rate_limited` | transient | this connection has reached the scoped-open refusal threshold |
| `malformed_encoding` | permanent | a `credential.sign` payload or a `credential.open` or `credential.seal` byte field failed strict standard base64 decoding |
| `invalid_recipient_key` | permanent | a `credential.seal` recipient key is not 32 bytes, or is a low-order X25519 point |
| `push_secret_unknown` | permanent | a `credential.seal` with `phone` names a secret that the vault can't derive: the key has no root, or the psk id is another one. Seal without `phone` instead (§ 13) |
| `seal_rate_limited` | transient | this connection has reached the scoped refusal threshold `credential.open` and `credential.seal` share |
| `corrupt` | permanent | the record failed to decrypt or parse and has been quarantined |
| `refresh_unsupported` | permanent | an operation that requires a refresh cannot run for this record |
| `needs_reauth` | auth_required | the provider refused the stored login for good (for example `invalid_grant`, or a GitHub App that is no longer installed) and it stays refused until a new login, the credential was deliberately retired, it has an unresolved refresh intent, or it can't be renewed and its known end has passed by the clock of the vault's computer (nothing is stored then, so a corrected clock ends the refusal) |
| `refresh_failed` | transient | the provider refused or the exchange failed |
| `credential_moving` | transient | the sign-in is on its way to another of the person's computers and its access token has ended, or is shorter than asked for; try again shortly |
| `vault_locked` | transient | the master key could not be resolved, or the vault is closed and waits for its password or its key (§ 6) |
| `store_error` | transient | a scoped grant lookup failed or `credential.list_scoped` could not read one complete snapshot |
| `grant_revocations_pending` | transient | the vault is applying delayed removals after startup, account change or a recovery; nothing was released |
| `invalid_category_name` | permanent | a category is outside `^[a-z][a-z0-9-]{1,31}$` |
| `invalid_service_name` | permanent | an API-key service is empty, contains `-gw-`, or contains a colon, whitespace, control character or `\|` |
| `service_in_provider_catalog` | permanent | a provider registration names a service already owned by the fixed API-key catalog |
| `invalid_provider_id` | permanent | provider metadata fails `charset`, `length`, `duplicate`, `reserved`, or resulting-set `count`; text is `invalid_provider_id/permanent: rule=<rule> value=<value>` |
| `invalid_credential_id` | permanent | an id begins with reserved `category:` or contains `|` |
| `invalid_principal` | permanent | a grant principal is not `reserved` or contains `|` |
| `hub_audience_reserved` | permanent | an `account_token` grant for `cortexkit-hub` names any principal other than `reserved:ckbus`; no grant or audit row is written |
| `backup_audience_reserved` | permanent | an `account_token` grant for either backup audience names any principal other than `reserved:engram`; no grant or audit row is written |
| `account_login_required` | auth_required | this computer needs a valid local account enrollment; run `ck account login` |
| `enrollment_name_has_grants` | permanent | enrollment approval needs explicit consent to inherit existing name-bound grants; revoke them first or pass `--keep-grants` |
| `invalid_plan_tier` | permanent | a plan tier set with `ck auth set-plan` is outside `^[a-z][a-z0-9_]{0,31}$` |
| `charge_basis_override_not_allowed` | permanent | the credential does not authenticate as `apikey` or `gateway` |
| `invalid_params` (charge allowance) | permanent | `allowance` is malformed, not on v3, or supplied without `metered_api` |
| `report_status_not_credential_death` | permanent | `report_auth_failure` carried a `provider_status` outside {401, 403} |
| `condition_not_admitted` | permanent | the login or its refresh adapter does not admit the reported condition reason |
| `condition_status_refused` | permanent | a condition report carried a `provider_status` other than 403 |
| `condition_link_refused` | permanent | a condition report carried a link that its reason does not permit or that failed the link rules |
| `condition_home_owned` | permanent | the operator tried to clear a condition on a shared copy instead of at its home |
| `kind_mismatch` | permanent | replacement cannot change a stored credential's kind; no record, handle, or audit change |
| `approval_stale` | transient | the admin transaction would add effects not covered by the `ck auth` confirmation |
| `too_many_items` | context_overflow | a batch exceeded the per-request cap |
| `sign_payload_too_large` | context_overflow | a sign payload or the combined `credential.open` fields exceeded 1 MiB (`MAX_SIGN_PAYLOAD`) |
| `seal_input_too_large` | context_overflow | a `credential.seal` plaintext over 64 KiB, or info or aad over 1 KiB |
| `ttl_unsatisfiable` | context_overflow | a freshly minted token still cannot satisfy your `min_ttl_ms`, or an App Store Connect token read requested more than 1,080,000 ms |
| `scope_unsupported` | permanent | an authorized `credential.get_scoped` supplied `scope` for a remote copy or a record other than a token key |
| `rate_limited` | transient | the token key exhausted its mint budget for the sliding window |

An unresolved refresh intent prevents reads with
`needs_reauth`/`auth_required`: a storage failure after rotation must not cause the old
refresh token to be sent again, even if its access token is still fresh. Reconciliation
or an operator replacement must resolve that intent before the credential is served.
The vault first tries to save the new tokens for up to 10 seconds; reads of that
credential wait. `credential.status` then agrees with reads: it answers `ready: false`
with `needs_reauth`. While a renewal is still running, its intent doesn't change status.

**Codes from the admin write path, not the read surface:** `invalid_category_name`,
`invalid_service_name`, `service_in_provider_catalog`,
`invalid_provider_id`, `invalid_credential_id`, `invalid_principal`, `invalid_plan_tier`,
`charge_basis_override_not_allowed`, `enrollment_name_has_grants`, `hub_audience_reserved`, `backup_audience_reserved`,
`condition_home_owned`, `kind_mismatch`, and `approval_stale` are store-taxonomy
refusals (`StoreOpError::wire_code` in `credentials-core/src/store.rs`). A read never
produces them. Every other code in the table is a `ReadError` the read surface emits;
`read_error_wire_codes_are_golden_and_match_the_doc_table` in `read_surface.rs` checks
both directions.

`credential.policy_token` refusals, including `action_digest_unsupported` (`permanent`), are listed in [Policy-narrowed GitHub token](#policy-narrowed-github-token).
`credential.installation_repositories` refusals are listed in [GitHub App installation repositories](#github-app-installation-repositories).

For `kind_mismatch`, `admin.op` returns the existing `admin_refused` route Error with
message `kind_mismatch/permanent: '<id>' holds a <kind>; remove it first with ck auth remove --id <id> to store a different kind.`
For `credential_id_is_remote`, that message is `credential_id_is_remote/permanent: ` and then
the text for the person that [`login.start`](#loginstart) sends too. Older vaults sent the
code and class alone.
Older `ck auth` clients display that message without decoding the code. A replace that
already supported repairing unreadable records still does: there is no readable kind to compare.

Widening-approval refusals on live `admin.op` are `Error` frames with
`code: "admin_refused"` and the following `message` values, not in-result errors:

| Message | Meaning |
|---|---|
| `approval_declined/permanent` | The operator declined or the daemon is temporarily suppressing confirmation prompts. |
| `approval_unavailable/transient: reason=<reason>` | The check could not complete or the route closed before admission. |
| `approval_stale/transient` | The commit would add effects not covered by the confirmation. Run the command again for a new check. |

For `approval_unavailable`, a closed or cancelled confirmation can report
`route_closed`, `caller_cancelled` or `module_closed`. If the daemon cannot
verify the operator's presence, it can supply a reason of 1–32 characters
from `[a-z_]` (for example `app_only` when the check is restricted to the app).
Other defined reasons are `timeout`, `summary_invalid`, `not_permitted` and
`unsupported_platform` (no confirmer). Invalid reasons, unexpected replies,
and transport or decode failures report `provider_error`, not daemon detail
text. None of these refusals writes the requested change. `approval_requires_vault`
is an offline refusal, not a route error; see the
[operator runbook](operator-runbook.md#vault-safety-settings).

The authenticated recovery operations are listed in [§ 19g](#19g-authenticated-admin-recovery-operations).
They also use `admin_refused` frames, but include a reason in the decline message.

**On an unknown class:** render a generic degraded state. Do not fall back to the
nearest known class — each known class carries an actionable remedy, and applying the
wrong one (prompting a human for a transient network failure) is worse than saying
"something is wrong and I do not know what".

### 1a. Two refusal shapes, and only one of them carries a class

A read-surface operation can be refused in two structurally different ways, and a
consumer must handle both. This section exists because a consumer reading section 1
would reasonably conclude that every refusal carries a class, and one of these does not.

| | frame | body | carries `class` |
|---|---|---|---|
| the credential answered no | `Response` | `result.error.{code, class}` (or `results[i].error` for `credential.get_many`) | yes |
| the request never got that far | `Error` | `{code, message}` | **no** |

Some app refusals include `result.error.detail.causes`, an array of facts for
translated explanations. For example, a declined confirmation can carry
`[{"code":"approval_declined","group":"permission","started":"unknown"}]`.
On a failed `login.watch` event, look for `causes` on the event itself. The vault lists
the codes and groups it can report with `ck-claustrum --causes`.

These fields are optional. Ignore unknown facts. Keep using the original error
class, code and reason or the sign-in event to decide what happened. Neither the
absence of a cause nor `started: "unknown"` means a change is safe to repeat.
The facts aren't part of an approval statement or its signature.

The second shape is the transport refusal: a malformed frame, an unknown operation, or
ordinary read params that failed to decode (`invalid_params`). Enrollment operations
and `module_secret.*` are exceptions: their typed-param decode failures are classified
`Response` refusals (`invalid_params`/`permanent`), as described in § 2.1 and § 19.
`recovery.derived_key`, both passkey recovery operations, and desktop
recovery-key creation and import use the same classified refusal shape
(§ 19a, § 19b, § 19c and § 19e).
`operator.op` and `login.*` are also exceptions: after admission, typed-param decode
failures are `Response` refusals with `result.error.{code, class, message}` and
`invalid_params`/`permanent` (§ 20 and § 21). Desktop carrier refusals use the
classless `Error` shape described in § 20, even for malformed params.
`operator.request` and `operator.request_status` are exceptions too: after
admission, their param decode failures are `Response` refusals
`result.error.{code, class}` with `invalid_params`/`permanent` and no `message`
(§ 20a). `access.approve` param failures keep the transport `Error` shape.
Purpose-bound ck-bus signing input refusals use the classless transport `Error`
shape with `invalid_params`, after authorizing the caller; ordinary request decoding
is unchanged.
The transport refusal is emitted by `send_route_error` in the daemon's
`lib.rs` using `subc_protocol::ErrorBody`, whose fields are `code`, `message` and an
optional `detail` — **there is no `class` field on that type**, so its absence is
structural rather than an omission on some paths.

**Why the class vocabulary is deliberately not extended to cover it.** The four classes
each name a remedy the consumer can act on — retry, reduce, re-authenticate, give up.
A transport refusal has no such remedy, because it means the request itself was wrong:
the fix is a code change in the caller, not a different action at runtime. Labelling it
`permanent` would be true in the useless sense and would invite a consumer to treat a
bug in its own serialisation as a credential verdict.

**What a consumer must do:** distinguish the two by FRAME TYPE before decoding. An
`Error` frame is never a statement about a credential — do not map it into a credential
state, do not mark anything `needs_reauth`, and do not delete client state on it.

**Some `Error` codes are definitive: retrying or reconnecting cannot change them.** They
say nothing about a credential, but the same request will be refused the same way on
any connection, so a retry loop around them only delays the failure. Stop and surface
the code:

- `unknown_method`: the vault does not implement the operation. From a released vault
  this means **the vault predates that operation**: update the vault. Vault 0.7.0 also
  answers it for the operations of signed command lists and of the signed bot policy, which
  it dropped: update the caller. (The one
  exception is `auth.watch_scoped`, where `unknown_method` is the documented signal to
  fall back to polling `credential.list_scoped`.)
- `invalid_params`, `invalid_request`: the params, or the whole request body, did not
  decode. The fix is in the caller's serialisation.
- `flow_scopes_unsupported`: a route opened under a flow scope; the vault never serves
  those.
- `invalid_control_body`: this vault build cannot decode the daemon's route bind; the
  daemon is newer than the vault in a way the vault cannot follow. Update the vault.
- `unknown_module` (sent by subc, not the vault): no module with this id is registered
  or supervised on the daemon at all. A vault that is starting, restarting or busy is
  reported as `module_warming`, `module_reloading`, `target_unavailable` or
  `module_timeout` instead. These codes can be retryable.

Both clients use the subc daemon's shared route-open retry rule for coded terminal refusals. Unknown
codes and `missing_identity` are terminal. A normally retryable code is terminal
when `detail.expected_back` is `false`. This does not change how clients handle
connection loss without an error reply. The TypeScript client reports a terminal
refusal as `permanent`/`gone`; the Rust client reports it as unclassified and not
retryable. Neither classification describes the credential's state.

`admin_refused` is sent by admin operations, never by a credential read.

**And do not decode an `Error` frame's body as a result.** A decoder reaching for
`result.credentials` in an `Error` body gets a missing-field failure, which presents as
corruption and sends the reader hunting a serialisation defect in the producer that does
not exist.

---

## 2. Addressing

Three ways to be authorized, and they differ in what they prove.

**A capability handle** (`ckh_…`) is a bearer token. Possession is the authorization;
there is no principal check. Treat it as a secret: it belongs in a `0600` file, never in
a log line, an error message, or a shell history. The vault never logs one.

**A supervised module principal** is the supervisor's attestation, stamped at route-bind.
For a channel-registered module, the inherited registration stream proves the
spawn's identity. Its HELLO omits `launch_nonce` and declares
`registration_channel: true`; `supervisor.provenance` reports `registration: channel`.
The vault's separate outbound connections authenticate with the connection-file key,
then present a fresh single-use `self` claim minted over the live registration
connection (`claim.mint`, then `claim.present`). Claim-bound route opens omit
`consumer_identity`: an explicit identity conflicts with the connection binding.
Failed minting or presentation refuses the outbound call without sending it anonymously.
The config gate uses the registration control lane itself and sends no consumer identity.

On the legacy nonce path, a supervised module's calls to
another module's route surface carry `Principal::Reserved { module_id }` when its
`route.open` presents the `consumer_identity` (`SUBC_MODULE_ID`, `SUBC_LAUNCH_NONCE`) that
the daemon injected at spawn; the daemon verifies the nonce against the live supervisor and
stamps the principal into the `route.bind` it relays here. A `route.open` WITHOUT it is
`Direct` regardless of who sent it, and a mismatched nonce is refused
`bad_consumer_identity` rather than downgraded. The auth handshake proves connection-file
access and carries no identity at all.

Nonce-based clients attach the pair (`ConnectOptions.consumer_identity` in older
SDKs reads both variables when non-empty). A HAND-ROLLED NONCE CLIENT MUST SEND IT,
and that is the entire
difference between a scoped call that works and one that answers `not_found`: a consumer
dialling over a raw socket plus `authenticate_client` arrives `Direct` and every scoped op
refuses it correctly.

**On the nonce path, nonce possession, not process ancestry, is the authority boundary.** The supported
handoffs are an inherited descriptor and, when no descriptor is named, the
`SUBC_LAUNCH_NONCE` environment fallback. The vault reads and closes its nonce
descriptor before spawning children; before that read the descriptor is inheritable.
The environment fallback can also be inherited unless scrubbed. Neither delivery mode
alone proves that every helper lacks the nonce, and `env_clear` alone does not close an
inherited descriptor. Do not assume a child is automatically `Direct`, the principal
for a route that presents no launch identity.

Helpers that should be anonymous must omit `consumer_identity` on `route.open`
(`consumerIdentity: null` in subc-client), and launchers must scrub nonce environment
variables and close nonce descriptors before spawning untrusted helpers. `ck auth` and
the TypeScript vault client deliberately omit route identity so inherited launch
credentials cannot lend them the host's `Reserved` identity, the principal a supervised
module gets by presenting its own launch nonce.

A host-launched plugin without a supervised launch identity uses an enrollment token.

**A route opened under a flow's scope is refused at bind.** If the `route.bind` stamp's
scope carries `flow_id`, the vault answers the bind with an error frame, code
`flow_scopes_unsupported`, and binds nothing. The vault authorizes on the bind's principal
and never on its scope, so serving such a route would hand a flow whatever the opening
module's grants reach. A scoped route without a `flow_id` binds as before. A `route.bind`
this build cannot decode at all is refused the same way, code `invalid_control_body`, so it
fails at once instead of waiting out the daemon's bind timeout.

**Callosum-forwarded channels are isolated.** On `reserved:callosum` only, a harness
derived from the authenticated peer can select a federation member channel (§14) or a
phone channel (§15). Neither borrows callosum's grants. Both refuse bearer params
(`handle`, `enrollment_token`) with an `invalid_params` Error frame. With the member gate
off, the older behavior remains: a `fed-` harness has no principal but can still use a
vault-local bearer secret on credential operations. A phone setting off or unreadable
never enables phone operations. Other principals' harnesses are ignored.

**`secret.use` is addressed by sender, not by grant.** Only `reserved:aft` and
`reserved:cerebellum` may call it. When they act on behalf of
a Fonso (your long-lived AI partner), the vault takes the Fonso's scope only
from the supervisor's `ScopeStamp`, which they relay in the params (§15). Every
other caller, including Direct and all callosum-forwarded channels, gets the uniform
`not_found` before its params are read. No read grant, handle or enrollment token
reaches a Fonso secret.

**An enrollment token** is the vault's OWN attestation: it minted it, holds only its
hash, and can revoke it. This is how a host-launched consumer gets a name that grants can
reach. Present it in the params (`enrollment_token`) on `credential.list_scoped` or
the credential-id forms of the scoped operations in the address matrix below;
see § 2.1. It is not a replacement for a bearer handle.

Grants name one of the two principal kinds, per operation:

    ck auth grant --principal reserved:<module> --selector-kind exact --selector <id-text> --operation read
    ck auth grant --principal enrolled:<name>   --selector-kind category --selector <bare-name> --operation read

**`--prefix` is gone and is REFUSED, not aliased.** Its reach changed whenever someone
named a new credential. A former `--prefix` that named a family is a **category** now; a
former one that named a single credential is `exact`. Aliasing it to `exact` would have
succeeded while granting nothing, because a prefix like `apikey:` names no credential
exactly.

Selectors are stored as **bare text** — an `exact` selector is the credential id, a
`category` selector is the bare category name. Neither carries a kind marker; the kind is
its own column. (Audit TARGETS do carry `category|<name>`, and split on the **first**
`|`.)

**`exact` means byte equality.** A grant on `signing:agent-assertion:1` covers exactly
that id and does NOT cover `…:10`. This is narrower than the old prefix behaviour, which
is the point: a grant whose reach can grow when someone else names a credential is not a
grant you can reason about. Use `category` when you want a set that moves, and it moves
only when an operator assigns the category under the master key.

A grant carries one operation. Each authorizes only its own surfaces, and none implies
another (`deposit` and `account_token` are described in sections 11 and 12):

| grant operation | authorizes | does not authorize |
|---|---|---|
| `read` | `get_scoped` (the token), scoped `status`, `public_key`, `report_auth_failure`, `report_condition`, `clear_condition`; identity in `list_scoped` | `sign`, `open` |
| `sign` | `credential.sign` with a signing key; the row (without identity) in `list_scoped` | the token, `public_key`, `open` |
| `open` | `credential.open` with a KEM key; the row (without identity) in `list_scoped` | the token, `sign` |
| `list` | the row in `list_scoped` WITH its identity (`account_id`, `person_id`, `org_id`, `email`, `org_name` where present) and `refresh_adapter` | every other operation: no token, no status, no key use, no report |
| `seal` | `credential.seal` with a KEM key; the row (without identity) in `list_scoped`. **Exact selector only** | the token, `public_key`, `sign`, `open` |
| `policy_token` | [`credential.policy_token`](#policy-narrowed-github-token) limited by approved fleet grants and `credential.installation_repositories` for discovery, on one GitHub App credential. Each method enforces its partner allowlist. **Exact selector only** | `get_scoped` or any other `read` authority |
| `installation_token` | `credential.installation_token` for `reserved:entorhinal` on `opaque:cortexkit-github` (§ 16b). **Exact selector only** | `get_scoped`, `policy_token`, or the GitHub picker reads |
| `account_identity` | [`account.identity`](#121-account-identity-accountidentity) with audience `cortexkit-account` | token issuance, signing, or any credential read |

An operator can add or revoke `policy_token` with `ck auth grant` or
`ck auth revoke-grant`, using `--selector-kind exact --selector <credential-id>` and
`--operation policy_token`. Category and audience selectors are refused. `read` does
not confer `policy_token`, and a module declaration cannot request it. The hand grant
appears as `policy_token` in `ck auth grants` and the apps' permission list.

`list` is the account roster without the tokens, for a consumer that chooses which
account serves a request and must never be able to fetch one. It unseals the record only
to read those metadata fields; no payload leaves the vault. A `list`-only principal that
calls `get_scoped`, scoped `status`, `sign`, `public_key`, `open` or `report_auth_failure`
is refused with the same `not_found` as a principal holding no grant at all, so it also
cannot use those surfaces to learn whether an id exists.

| operation | handle | credential_id | enrollment token |
|---|---|---|---|
| `credential.get` | yes | — | — |
| `credential.get_many` | yes | — | — |
| `credential.get_scoped` | — | yes (`read`) | yes |
| `credential.list_scoped` | — | principal-addressed; all of the caller's grants | yes |
| `credential.sign` | yes | yes (`sign`) | yes (credential-id form) |
| `credential.open` | — | yes (`open`) | yes |
| `credential.seal` | — | yes (`seal`) | yes |
| `credential.public_key` | yes | yes (`read`) | yes (credential-id form) |
| `credential.status` | yes | yes (`read`) | yes (credential-id form) |
| `credential.report_auth_failure` | yes | yes (`read`) | yes (credential-id form) |
| `credential.report_condition` | — | yes (`read`) | yes |
| `credential.clear_condition` | — | yes (`read`) | yes |

A request carries exactly one address. `credential.status` with both a handle and a
`credential_id` is refused as `invalid_params`
(`tests::scoped_status_rejects_both_addressing_forms_as_invalid_params`). A report carrying
both addresses or neither is refused as a malformed request
(`tests::a_report_supplying_both_addresses_or_neither_is_refused`).
`credential.status` with neither address is the overall vault-health probe.

`enrollment_token` selects the principal for a scoped credential-id request or
`credential.list_scoped`; it is not an additional credential address and does not
authorize a handle-form request.

**Scoped grant lookup failures.** If the store fails while checking grant coverage,
the operation returns `store_error` / `transient` in `result.error`. This reply does
not depend on whether the target exists or the caller has a grant for it. When the
store works, unknown and ungranted targets remain indistinguishable (`not_found`).

**Batch envelope.** `credential.get_many` takes `params: { items: [{ handle, ... }, ...] }`
and returns a `Response` with top-level `results`, not `result`. Each entry is either
the ordinary get success fields or `{ "error": { "code": "...", "class": "..." } }`,
in request order; one item's refusal does not fail the other items. An over-cap batch
is refused as a whole with exactly one entry:

    {"results":[{"error":{"code":"too_many_items","class":"context_overflow"}}]}

There is no per-item execution in that case. A batch whose params cannot decode
instead receives the classless `invalid_params` `Error` frame from § 1a.

Signing keys minted with `ck auth mint-signing-key --audit-each-signature` opt
into a permanent per-signature history. After key and payload validation, but
before signing, the vault commits one HMAC-chained row with `audit_log.op = sign`,
the credential id, the plain SHA-256 of the exact decoded payload, and the resolved
`reserved:<module>` or `enrolled:<name>` actor. Anonymous handle holders use the
existing `conn-N` channel attribution. Payload bytes are never recorded. A failed
audit write (including a lost writer fence) returns `store_error` / `transient`
and no signature; refused payloads write no signature row. Keys without this
sealed flag (including existing keys) retain the no-write signing path. Signed bytes
are published with the signature, so the plain hash lets anyone compare those bytes
with the sign row without a vault key.

The public key id is derived from the signing key and returned with the signature,
not stored in an extra audit column. A sign row belongs to the key generation
installed by the most recent `put`/`overwrite` row for that credential id; the
chain orders signatures around replacements. Normal rotation uses a new id.
Older record decoders ignore the additive flag; rollback reads remain compatible,
but older binaries do not enforce this policy and drop it when rewriting a record.

### Purpose-bound ck-bus signing keys

Daemon startup creates these Ed25519 keys on every computer, including computers
that are not hubs:

| credential id | purpose |
|---|---|
| `signing:bus-leaf:1` | sign the hub's NATS connect nonce |
| `signing:bus-hub-operator:1` | sign NATS operator JWTs |
| `signing:bus-hub-account:1` | sign NATS account/user JWTs |
| `signing:bus-hub-tls:1` | sign the hub's TLS 1.3 server CertificateVerify |
| `signing:bus-federation-account:1` | sign NATS user JWTs for modules in the computer's federation account |

Creation is create-only: one `fleet_key_create` audit row per missing key, with
actor `vault`, and no replacement or new row on a subsequent start. Startup never
replaces a key, including the hub TLS key. All generations
under these five prefixes admit only exact `read` and `sign` grants to
`reserved:ckbus`. Other principals, operations, non-exact selectors naming these
keys, and bearer-handle minting receive `bus_key_reserved` / `permanent`. Category
grants never cover these keys. `read` exposes the public half, not the private key;
the NATS server never receives private material.

Every vault-key signing entry point applies the same core purpose check to the
decoded signing bytes, including `credential.sign` and operator `ck auth sign`:

- **Leaf:** exactly 15 bytes, each in `A-Z a-z 0-9 - _`. This is the unpadded
  base64url NATS nonce representing 11 random bytes, not its decoded random bytes.
- **TLS:** exactly 64 bytes of `0x20`, the ASCII context
  `TLS 1.3, server CertificateVerify`, one `0x00`, then exactly 32 or 48 transcript
  hash bytes (RFC 8446 §4.4.3). No extra bytes or other context is accepted.
- **Operator/account JWT:** at most 65,536 bytes total, exactly two nonempty,
  unpadded base64url segments separated by one dot (`<header>.<claims>`). The
  decoded header must be a JSON object with `alg: "ed25519-nkey"` and `typ: "JWT"`;
  additional header members are allowed. This is the JWT signing input, without
  the signature segment.

An input outside its key's purpose receives a classless transport `invalid_params`
Error, with no signature or write. Unauthorized callers still receive uniform
`not_found` regardless of their input. Other signing keys continue to accept arbitrary bytes
within their existing caps. These startup keys have `audit_each_signature = false`,
so consumer TLS handshakes and other consumer signatures add no per-signature audit
row. They are not opted into operator signing: `ck auth sign` requires a separate
operator opt-in as for any other key. If opted in, operator signatures still require
their normal durable audit row and still apply the purpose check.

**`bus.hub_tls_rotate`** (`bus-hub-tls-rotate/v1`, write) replaces
`signing:bus-hub-tls:1` after a confirmed hub move. It is available only to
`reserved:ckbus` with an exact `sign` grant for that id. Everyone else, including
the operator's direct route, receives uniform `not_found` before parameter
validation. Like scoped `credential.sign`, it does not use the limiter for
handle-based fetches, and it follows the signing route's locked or closed vault
behavior.

The request is an object containing only `expected_public_key`: the 64 lowercase
hex digits of the raw Ed25519 public key to replace. Any other member or form
returns `invalid_params`. The reply is an object with `public_key` (64 lowercase
hex digits), `key_id` (as returned by `credential.public_key`), and the integer
`record_version`.

When the expectation matches, the vault replaces the key pair in place, increases
`record_version` by one, and writes an `overwrite` audit row attributed to
`reserved:ckbus`, all in one transaction. Grants and record flags are unchanged,
and the old private key is not retained. If the
expectation does not match, the vault returns the current key and version without
writing anything, so retrying the same request after a lost reply is safe. A
missing row is `not_found`; the vault refuses a retired or invalidated row with
`needs_reauth`, a non-signing key with `kind_not_signable`, and an unreadable
key with `corrupt` (or `vault_locked` if the master key does not match), as in
`credential.sign`. This operation never creates or repairs a record.

### 2.1 Enrollment, for a consumer with no supervised identity

The ceremony is `auth.enroll_propose` → operator approval → `auth.enroll_poll`, with
`auth.enroll_rotate` for later rotation.

1. **Propose.** You mint a 32-byte request secret encoded as exactly 64 lowercase
   hex characters. Send `request_secret_hash` as the lowercase hex SHA-256 of the
   **32 decoded bytes**, not of the 64-character UTF-8 hex string, and receive a
   request id. **Persist the secret and hash before you send**, so a crash between the call and its reply
   does not leave you unable to poll a request that exists.
   Optional `display_name` proposes a person-facing label, such as
   `Claude sign-in for Pi`. The vault trims surrounding whitespace and accepts
   1–40 Unicode scalar values. It refuses control characters (Cc), U+2028/U+2029,
   bidi controls (U+061C, U+200E/U+200F, U+202A–U+202E, U+2066–U+2069), and
   zero-width characters (U+200B–U+200D, U+FEFF), with `invalid_params`; it never
   truncates. An older vault refuses this field as `invalid_params`.
   Optional `requested_grants` is a nonempty array of at most four entries, each
   `{"selector":{"category":"llm-provider"},"operation":"read"}` or
   `{"selector":{"exact":"apikey:zai"},"operation":"list"}`. Only `read`
   and `list` are accepted; selectors use the ordinary store grant validation.
   An empty array, duplicates (same selector and operation), more than four entries,
   any other operation, malformed selectors, unknown entry fields, or a non-array
   (including null) refuses as `invalid_params` / `permanent`, with no stored request.
   Omission retains the original enrollment-only ceremony. Older vaults refuse the
   field as `invalid_params`; clients must explicitly choose whether to retry without
   it, since that refusal also identifies malformed grants. A resumed proposal keeps
   the first request's list and display name; it cannot widen or remove either.
2. **Wait.** An operator approves with the master key (`ck auth enroll approve`),
   or the person approves from the Alfonso desktop with a signed approval (§ 20a).
   A request waits one hour for an answer. Each card that the desktop files about it keeps
   it waiting until one hour after the card ends, so the person can be asked again. The
   last card can be filed 12 hours after the proposal. A desktop approval leaves at least
   15 minutes to collect the token. Don't count these times yourself: keep polling for
   as long as the reply is `pending`.
   `ck auth enroll list` shows the proposed display name. Approval admits a NAME and mints nothing — which is what stops a squatter who proposed
   a name it does not hold from collecting a token even if approval is granted by mistake.
3. **Poll.** Send `request_secret` as the original 64 lowercase hex characters,
   not the hash. The first successful poll, authenticated by that secret, mints the
   token. `pending` means keep polling; every other reply is terminal.

   **If the reply is lost** (the connection breaks or times out before you have read
   it), poll again with the same `request_id` and `request_secret`. The vault stores
   only the token's hash, so it can't send the same token twice. For 10 minutes after
   the first collection it answers with a new token instead, in the same `approved`
   form with `token_generation` 1, and the token from the earlier reply stops working
   in the same transaction. **Use only the newest token.** Don't poll again once you
   have saved a token, because that replaces it. If you are left with several
   replies and can't tell which is the newest, poll once more. The 10 minutes count
   from the first collection, and collecting again doesn't extend them.

   A collected request answers `already_consumed` when nothing more is handed out:
   the 10 minutes are over, the token was rotated (`auth.enroll_rotate`) or reissued
   by the operator, or the enrollment was revoked. The refusal changes nothing, so a
   token you already hold keeps working if it did before. If you hold none, the operator can
   issue one with `ck auth enroll reissue`. A wrong secret answers `not_found`, as
   before, and changes nothing.
4. **Persist at `0600`** with a parent directory that is not group- or world-writable.

**Operator approval and revocation.** The master-key-authenticated `admin.op` body
`{"op":"admin.enroll_approve","v":2,"request_id":"<id>","final_name":"consumer"}`
admits a pending request without minting a token. Optional `keep_grants` defaults to
`false`; if the unused final name already has grants (including grants retained by
older revocations or deliberately preprovisioned), approval refuses through the existing
admin refusal path as `enrollment_name_has_grants` / `permanent` unless
`keep_grants:true` explicitly authorizes inheritance. The grant check and approval
are one transaction. `ck auth enroll approve` lists those
grants and explains how to revoke them or consent with `--keep-grants`. The success
result is `{"enrollment_id":"<id>","name":"consumer"}`, with optional
`display_name` when a label was approved. The optional admin field `display_name`
(`ck auth enroll approve --display-name <text>`) replaces the proposed label under
the same validation rules; an empty override refuses without changing the request.
Without an override, approval keeps the proposed label. Without either, it stores
no label. The CLI prints the approved label. Only an approved label is stored on
the enrollment; token rotation preserves it, revocation removes it, and reusing
the enrollment name does not inherit it.

Optional `grant_requested:true` on `admin.enroll_approve` applies **only the list
stored with the pending request** to `enrolled:<final_name>`. It defaults to false
when omitted, preserving older CLI behavior; the approve body never accepts a new
grant list. Enrollment, ordinary grants, grant-generation changes, and the same
audit rows as `ck auth grant` commit in one transaction, checked against the store's
current writer lease so a superseded writer cannot approve. The grant-generation
counter tells permission readers that grants changed. A grant or audit failure rolls
all of them back. `keep_grants` remains independent consent
to inherit any existing name-bound grants. Created grants appear normally in
`ck auth grants` and `permissions.list` with an enrolled holder.

`ck auth enroll list` and approval show the stored requested grants and their current
reach (the number of matching credentials) before consent, including exact credential
ids. A zero-reach warning means no credential matches now, not that approval is invalid. With
requested grants, interactive approval asks `Approve and grant these? [y/N]` unless
an explicit choice is supplied. Non-terminal approval requires `--grant-requested`
or `--no-grants`; combining them refuses. `--no-grants` approves only the enrollment.
Without a requested list, approval behaves as before. Additive proposal and approve
request bytes are pinned by `enrollment_requested_grants_wire_golden`; malformed
grant refusals and the four/five-entry boundary are exercised by
`enrollment_requested_grants_validates_shapes_and_four_entry_boundary` against the
same `invalid_params` envelope pinned in the enrollment wire fixture.

**Operator labeling.** The master-key-authenticated `admin.op` body
`{"op":"admin.enroll_label","v":2,"name":"consumer","display_name":"My plugin"}`
sets the display name of a live approved enrollment under the same validation
rules. `display_name:null` clears it. The result is
`{"name":"consumer","display_name":"My plugin","changed":true}` (or a null
display name when cleared). Repeating the current value returns `changed:false`
without an audit row. Unknown and revoked names refuse as missing enrollments.
The label update and audit append are atomic; grants, token material, token
generation and approval details are unchanged. This is an operator operation,
not a consumer route.

`{"op":"admin.enroll_revoke","v":2,"name":"consumer"}` revokes the live enrollment
and every grant on `enrolled:consumer` in one transaction. Each removed grant gets a
normal `grant_revoke` audit row. Its success result keeps `revoked:true` and adds
`removed_grants`, an array ordered by selector kind, selector, then operation. Each row
uses the existing grant inventory fields: `principal_kind`, `principal_id`,
`selector_kind`, `credential_prefix` (the selector text), `operation`, and
`created_at_ms`. The array is empty when no grants were removed. The CLI prints the
removed grants. Consumer token rotation (`auth.enroll_rotate`) and operator reissue
preserve grants because they keep the same enrollment. Golden admin request and reply
examples are pinned by
`enrollment_regression_admin_wire_examples_pin_consent_and_removed_grants` in the
enrollment wire fixture below. Consumer token replies and refusal shapes are unchanged.

**Refusals.** Every enrollment op refuses in the same shape as a read-surface
refusal: a `Response` frame whose body is

    {"result":{"error":{"class":"<permanent|transient>","code":"<refusal code>"}}}

`class` is a member of the four-class set in § 1 and carries the retry policy;
`code` names the outcome (`pending_exists`, `pending_queue_full`, `invalid_params`,
`not_found`, `already_consumed`, `superseded`, `stale_generation`, and `store_error`
when the vault's store fails). Only `pending_queue_full` and `store_error` are
`transient`. The exact bytes are pinned in
`crates/credentials-module/tests/fixtures/enrollment_wire_contract.json` by
`enrollment_wire_fixture_pins_exact_requests_successes_and_nine_refusals`.

Malformed typed params for `auth.enroll_propose`, `auth.enroll_poll`, and
`auth.enroll_rotate` produce the same classified `Response` envelope, with
`invalid_params`/`permanent`. Unlike ordinary read-param decoding in § 1a, they do
not produce an `Error` frame. Malformed outer request frames and unknown operations
still produce classless `Error` frames, which are not enrollment verdicts. Do not
treat those as `not_found`, `superseded` or any other enrollment refusal.

Then present the token on the scoped ops. Three properties worth knowing:

- **A presented token decides who you are**, overriding any ambient bus principal. If you
  send one, you meant it.
- **A token that does not resolve REFUSES.** It does not fall back to your bus principal.
  Otherwise a revoked consumer would keep working from whatever identity its transport
  happens to carry, which would make revocation a property of your process rather than of
  the vault.
- **A revoked enrollment answers exactly like an unknown token** (`not_found`,
  `permanent`), so you cannot distinguish "revoked" from "never existed" — and neither
  can anyone enumerating consumer names.

An older daemon REFUSES a token-bearing call at decode rather than ignoring the token: the
params struct is `deny_unknown_fields`. You will see an explicit decode refusal, not a
plausible list computed for grants you do not hold.

### 2.2 Declared grants for first-party modules

The daemon may attest a module's approved `provider_declarations.claustrum` entry in
the `caller` record of `route.bind`. The daemon sends that record only to targets that
declare `caller-attestation/v1`, which the vault's manifest does. The daemon has
already selected the vault's entry;
the vault reads that declaration as given, not as a request for operator consent.
Declared grants supplement hand-made grants without creating `read_grants` rows.

**Admission is conjunctive.** A declaration is admitted only when all of these hold:

- The bind principal is `Principal::Reserved` (`reserved:<module>`).
- `caller` is present, its `claim` is `Own` (`own` on the wire), and `first_party` is true.
- Both `declaration` and a non-empty `declaration_digest` are present.
- At bind, the channel's `route_caller` is `RouteCaller::Principal(Some(p))`, with `p`
  equal to the bind principal.

`Member`, `Phone`, `Refused` and `Principal(None)` never qualify, including a callosum
`fed-` route with its principal-mapping gate off. Relay claims and third-party binds
get no declared grants. `origin` is recorded but does not gate admission.

**Declaration schema and closed operation set.** The top-level object is
`{"v":1,"grants":[entry, ...]}`. Each entry has exactly one of these shapes:

| Selector shape | Allowed `operation` strings |
|---|---|
| `{"category":"<category>","operation":"<operation>"}` | `read`, `list`, `deposit` |
| `{"audience":"<audience>","operation":"account_token"}` | `account_token` |
| `{"exact":"opaque:cortexkit-github","operation":"installation_token"}` | `installation_token`, only for `reserved:entorhinal` |
| `{"exact":"relay:github","operation":"read"}`, `{"exact":"relay:github-apps","operation":"read"}` | `read`, only for `reserved:plexus` |

The operation string is checked against this closed set before other entry validation.
Other strings are skipped with reason `operation`, even when they are valid hand-grant
operations: `sign`, `open`, `seal` and `policy_token` are not declarable, and
`account_token` is declarable only with an audience selector. `installation_token` is
declarable only in entorhinal's declaration and only with that exact selector; another
principal, selector kind or exact id is skipped with reason `operation`.
`read` of an exact id is declarable only in plexus's declaration and only for
`relay:github` and `relay:github-apps`, the sign-ins for GitHub events; any other is
skipped with reason `selector`. `ck account relay connect github` and
`ck account relay connect github-apps` store these records on one computer. Key sync
brings them to the others, where nobody ran those commands. They then
appear in `credential.list_scoped` and `auth.watch_scoped` as with a hand grant. A record
that doesn't exist is absent there. An older vault skips only these entries.
Every whitelisted entry must also pass the same full-tuple validation as `ck auth grant`
for the reserved module, selector kind, selector and operation. Category names must satisfy
the vault's category-name grammar; `deposit` is valid only for `browser-session`.
Audiences must be in the vault's account-token audience allowlist (`ACCOUNT_TOKEN_AUDIENCES` in credentials-core).
For example, `{"category":"llm-provider","operation":"deposit"}` grants nothing.

Unknown top-level keys are ignored. A version other than `v:1`, a missing or non-array
`grants`, or more than **32 raw entries** rejects the whole declaration; the cap is
checked before deduplication. Unknown entry fields, non-string entry values, refused
tuples, other `exact` selectors and all other entry shapes are skipped whole, because an
unknown field could have been intended to narrow the authority. Duplicates collapse.
A valid empty array grants nothing and does not warn. Rejection or skipped entries never
fail the bind; they produce one WARN per (module, declaration digest) per process,
identifying skipped indices and reasons, or the whole-declaration reason. Apart from
validated category or audience names and the fixed installation-token id, entry values
are never logged.

**Route lifetime and effective authority.** The admitted set belongs to the route's
bind state: re-bind replaces it and Goodbye drops it. A declaration can change within
one module process. Each change bumps the attestation's `authority_epoch`, and the
daemon closes that module's routes with close reason `authority_changed`. A declared
grant never outlives the bind it came from; it is not process-wide authority.

For each accepted request, the dispatcher captures the route's declared set together
with its caller before spawning the handler. That set joins the principal's hand-made
grants, deduplicated, **only when the request's resolved principal is the same
`reserved:<module>` as the captured bind principal**. A later re-bind cannot lend its
set to an already accepted frame. Enrollment tokens resolve first: a request carrying
`enrollment_token` never sees the declared set, whether the token is valid or invalid.
This also applies to `auth.watch_scoped`.

Under that predicate, declared `read`, `list`, `deposit`, `account_token` and the one
admitted `installation_token` grant cover the same scoped operations as equivalent
hand-made grants, including individual
credential-id requests covered by a category and remote records. Before consulting any
grant, the transfer-key fence checks the resolved principal and key use: category coverage
cannot expose vault transfer keys beyond callosum's announcement access, and secret-deposit
keys remain inaccessible. First-use diagnostics remain under the resolved principal.
`sign`, `open` and `seal` still require hand-made grants. For `credential.installation_token`,
the captured declaration is checked with the hand grants both before minting and in the
same fenced write as the issue audit. For `credential.list_scoped`,
the union replaces the caller's grant list before existing filtering and projection:
`deposit` remains absent from row `operations` and `grant_tuples`,
`grants == grant_tuples.length`, and the view digest follows the resulting rows and
tuples. `auth.watch_scoped` captures the subscribing route's declared set and principal
at subscribe. No new `credential.*` reply field is added. `connectors.list`,
`permissions.list` and `permissions.revoke` are unchanged.

**Last-seen inventory and audit.** Schema step 45 adds `declared_grant_sets`, keyed by
`module_id`, with `declaration_digest`, `approved_declarations_digest`, `origin`,
`grants_json`, `skipped_count` and `first_seen_ms`. `grants_json` is a compact JSON array
of `{"selector_kind":"<kind>","selector":"<selector>","operation":"<op>"}` objects
(`selector_kind` is `category`, `audience` or `exact`), with keys in that order, sorted by the
text-byte order of `(selector_kind, selector, operation)` and deduplicated. A rejected
declaration stores `[]`; `skipped_count` is advisory, and for a whole-declaration rejection
counts raw entries (zero when `grants` is not an array).

On an admissible bind, a missing row or a change to `(declaration_digest, grants_json)`
writes the whole row and one `declaration_seen` audit row in one transaction before
the bind is acknowledged; `first_seen_ms` is the time of that change. The audit actor is
`reserved:<module>`, target `declaration|<digest>` (or `declaration|none` when cleared),
and `payload_hash` is plain lowercase-hex SHA-256 of the exact canonical `grants_json`
bytes. The audit chain format is unchanged. An unchanged key writes nothing, even when
`approved_declarations_digest` or `origin` differ; those columns describe the last key
change. A store read or write failure leaves the route with no declared grants and a
WARN; the next bind retries.

A first-party bind meeting all other admission conditions with both `declaration` and
`declaration_digest` absent clears an existing non-NULL digest to NULL and stores `[]`,
with the same audit transaction. With no row or an already-cleared row it writes nothing.
Only one of the pair present, or an empty digest, grants nothing, warns and leaves the
stored row untouched. Other inadmissible binds also leave it untouched. The table is
the **last declaration each module presented**, not live authority: an uninstalled
module's row authorizes nothing, and a route bound earlier may have captured an older
set than the inventory shows.

#### Optional `admin.op` grant inventory fields

The existing authenticated admin transcript is unchanged. These are additive reply
fields; no existing Status field changes:

| Admin body (`AdminOpBody` variant) | Addition |
|---|---|
| `admin.status` (`Status`) | Optional `declared_grants`: an array of `{module_id, selector_kind, selector, operation, first_seen_ms}`, sorted by module then canonical tuple order; omitted when empty. |
| `admin.status` (`Status`) | Optional `declared_grants_incomplete: true` if the table cannot be read or any stored `grants_json` fails to parse. Unreadable rows are omitted with a WARN; a table failure omits `declared_grants`, without hiding existing status or hand grants. |
| `admin.status` (`Status`) | Optional `settings_grants`: last-seen rows `{module_id, selector_kind:"exact", selector, operation:"read", first_seen_ms, source:"settings"}`, sorted by module and id; omitted when empty. `first_seen_ms` is the arrival time of the last changed snapshot. |
| `admin.status` (`Status`) | Optional `settings_grants_incomplete: true` if the table cannot be read or a stored snapshot fails validation. Unreadable snapshots are omitted without hiding other status fields. |
| `admin.status` (`Status`) | `remote_credentials` rows, one for each shared copy, carry beside `id` and `categories`: `state` (`active`, `needs_reauth` or `corrupt`, as the home last said it), `home_computer` (`fed-computer:<32 lowercase hex>`, as in `connectors.list`), optional `home_computer_name` (what the person calls that computer; absent when the vault doesn't know it) and optional `needs_sign_in: true`. The last is present only when a new sign-in on the home is what helps: a home that refuses this computer leaves `needs_reauth` too. None of them changes `status`, the counts or `needs_reauth_ids`. Optional `hidden_logins` beside them names the logins of other computers that aren't used here because their id is taken, exactly as in [`connectors.list`](#logins-that-have-no-row). It is absent when there are none, and from older vaults. |
| `admin.grant_create_v2` (`GrantCreateV2`) | Optional `declared_covers: true` when the module's last-seen stored set already contains the tuple; the hand grant is still created normally. |
| `admin.grant_revoke_v2` (`GrantRevokeV2`) | Optional success field `declared_still_listed: true` when a matching hand-made row was revoked but the stored declaration still lists the tuple. |

`GrantRevokeV2` of a tuple present only in the stored declared set refuses with
`declared_grant` / `permanent`. The remedy names the module's approved declaration in
the daemon's configuration: change that approval, then let the module re-bind (restart
the module). The stored row is replaced at that bind; a vault-side revoke cannot
override declared authority. An unreadable or unparseable stored row never counts as
covering a create or revoke.

`GrantRevokeV2` of an exact read tuple present only in the settings inventory also
refuses with `declared_grant` / `permanent`. Its remedy says to remove the reference
from the module's approved setting. A matching hand grant can still be revoked normally.

A new CLI with an old daemon sees no declared inventory; an old CLI ignores the new
fields. `ck auth list` (including `--json`) and `ck auth status` output are unchanged.
Plain `ck auth grants` keeps stdout byte-identical, including `no grants`; when declared
rows exist it prints a one-line stderr pointer to `ck auth grants --declared`.
The opt-in command lists only well-formed declared rows, under
`declared grants (last declaration each module presented):`, with columns
`MODULE  SELECTOR KIND  SELECTOR  OP  REACHES  FIRST SEEN`. Category reach comes from
the same credential inventory as hand grants; audience reach is `token`. Zero
well-formed rows produce no declared table. Malformed reply elements are dropped;
incomplete inventory produces one stderr line without interrupting hand-grant output.
Offline mode reads the table read-only; a step-44 store has no declared output or warning.
When available, `--declared` also prints a separate settings inventory with `SOURCE`
set to `settings`; it does not add rows to plain `ck auth grants`.

#### Key references in approved settings

On stamped installs, the supervisor includes `settings_credentials: {generation,
refs}` in the `caller` attestation of `route.bind`. `generation` is the approved
configuration revision (0 to 2^53−1, like the other attestation integers). `refs` contains the sorted,
deduplicated credential ids from the calling module's approved user settings. An
empty list replaces the last list with no keys. An absent member conveys no settings
authority and leaves the last-seen inventory alone.

The vault admits the member only for an `own` claim on the matching `reserved:<module>`
principal route. `first_party` is not required. Relay claims, `fed-` routes, phones and
enrolled consumers do not inherit this authority. A member with over 32 raw refs or
any id that is not 1–256 printable ASCII bytes without spaces grants nothing and does
not fail the bind. The vault warns once per module and generation and logs no ids.

Each listed id supplements hand and declaration grants with exact `read` while its
record is an API key (`apikey`, including gateways). Use is pinned to the checked
incarnation and version. Other kinds answer the same `not_found` as an uncovered id.
No other grant operation is implied, including `list`, `sign`, `open`, `seal`,
`deposit`, `account_token`, `policy_token` and `installation_token`. A settings grant
adds no category grant.
The daemon closes the module's routes when the approved references change, and a
new bind replaces the earlier route's captured authority.

Schema step 55 stores each module's last-seen generation, canonical refs, their
SHA-256 and seen time. A changed generation or list writes one `settings_refs_seen`
audit row in the same transaction before the bind succeeds. A repeated snapshot
writes nothing. A store failure grants nothing for that member. The inventory is
not consulted when authorizing a read.

The [local MCP server key samples](../crates/credentials-module/tests/fixtures/local-server-key-v1/)
show the adapter's bind and scoped read before approval, with the approved key
reference, and after the reference is removed.

#### Approval wording

The code in `crates/credentials-core/src/store_declared_grants.rs` is the source of the wording, pinned with the live category table in `crates/credentials-core/tests/vectors/declared-grants-v3.2.json` and its companion `declared-grants-v3.2.SHA256SUMS`. The published v1, v2, v3 and v3.1 samples remain byte-identical. V1's parser cases and legacy approval wording are still checked against live code; v2 and v3 are checked against their published checksums. Regenerate v3.2 with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core --features test-support --lib declared_grants_v3_2_vectors_add_the_relay_sign_ins`.

The following is **the vault's approval text** for desktop daemon-approval screens.
Substitute the category's plain name from the table below and the literal audience;
fall back to raw JSON for an unrecognized declaration shape.

| Declarable shape | Vault text |
|---|---|
| Category `read` | Read your &lt;category name&gt; logins and keys |
| Category `list` | See which &lt;category name&gt; logins and keys exist (no secrets) |
| Category `deposit` | Save browser sign-ins into the vault (&lt;category name&gt;) |
| Audience `account_token` | Get short-lived CortexKit account tokens for &lt;audience&gt; |
| Exact `installation_token` | Get short-lived GitHub tokens to clone repositories through the CortexKit GitHub App |
| Exact `read` | Read the sign-in that receives GitHub events through CortexKit's server |

The table covers the current catalog's purpose categories and native families, plus
its built-in browser-session and GitHub App families (`CredentialCategory`,
`category_defaults` and `native_family_category`). Native families are derived from
adapter names, so they are not a closed vocabulary.
For a category not in the table, show the raw category name unchanged.

| Category | Plain name |
|---|---|
| `llm-provider` | model provider |
| `llm-gateway` | company AI gateway |
| `data-warehouse` | data warehouse |
| `cloud-infrastructure` | cloud infrastructure |
| `web-search` | web search |
| `media-provider` | speech and media |
| `embedding-provider` | embedding models |
| `connector` | connector |
| `browser-session` | browser sign-in |
| `antigravity-native` | Antigravity |
| `anthropic-native` | Anthropic |
| `cursor-native` | Cursor |
| `devin-native` | Devin |
| `digitalocean-native` | DigitalOcean |
| `github-app-native` | GitHub bot |
| `github-copilot-native` | GitHub Copilot |
| `gmail-native` | Gmail |
| `google-native` | Google |
| `kimi-native` | Kimi |
| `meta-native` | Meta AI |
| `openai-native` | OpenAI |
| `snowflake-native` | Snowflake |
| `xai-native` | xAI |

## 3. Reading a credential

`credential.get` returns the opaque payload as a JSON array of byte integers, plus
`expires_at_ms` and `record_version`, plus non-secret metadata where the vault has it
(`credential_id`, `account_id`, `email`, `org_name`, `person_id` for Claude and ChatGPT
logins, `org_id` for Claude logins, and `project_id` for `antigravity`).
Use `credential_id` only to verify a handle-to-manifest binding, never to route: it is an
operator-chosen label. Account routing pools on `account_id` (with the refresh adapter from
`list_scoped`), never on `record_version`: that bumps on every token refresh, so a key that
includes it splits one account into a new pool per refresh.

`credential.get_scoped` also projects an API-key descriptor from this vault's catalog
or provider registry when the credential id resolves to a row with hosts and auth,
including labeled ids such as `apikey:openai:work`. The fixed catalog takes precedence
over registrations. Local gateway settings take precedence over both (see
Company AI gateway credentials below). The three top-level fields are served together:

- `auth: {header, scheme}`: `header` is a lowercase HTTP header name; `scheme` is
  `bearer` (`Bearer <stored>`), `raw` (the stored value alone), `key` (`Key <stored>`),
  `token` (`Token <stored>`), or `basic` (`Basic <stored>`). The consumer adds only
  the prefix: for `basic`, the served value is already encoded and must not be encoded
  again. An unrecognized scheme does not describe a usable auth header; do not treat
  it as `raw` or `bearer`.
- `hosts: [..]`: exact lowercase receiving host names, sorted without duplicates,
  with no scheme, port, path or wildcard. A gateway's IPv6 loopback host is the
  bracketed string `[::1]`.
- `invalid_key: {status, error_code, error_code_field} | null`: an observation of
  what a deliberately bogus key returned. `status` is the HTTP status;
  `error_code_field` is an RFC 6901 JSON Pointer to the observed string `error_code`.
  Those two code fields are null together when no string code was observed. The
  vault never evaluates this evidence on a read; it uses it to check a key at sign-in.
  `invalid_key: null` means the descriptor is
  known but no invalid-key observation is recorded.

xAI API-key records (`apikey:xai` and labeled variants) allow `api.grok.com` and
`api.x.ai`; see the [Grok developer quickstart](https://docs.grok.com/developers/quickstart).
Key validation still uses `https://api.x.ai/v1/models`. The additional host is not
allowed for xAI OAuth tokens.

Login records with the following refresh adapters carry `hosts` alone, without
`auth` or `invalid_key`. The lookup uses the refresh adapter, not the credential id.

| Refresh adapter | `hosts` |
| --- | --- |
| `anthropic` | `["api.anthropic.com"]` |
| `openai` (ChatGPT) | `["chatgpt.com"]` |
| `antigravity` | `["cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com"]` |
| `xai` | `["api.x.ai"]` |
| `meta` | `["api.meta.ai"]` |
| `google-workspace` | `["calendarmcp.googleapis.com", "chatmcp.googleapis.com", "docsmcp.googleapis.com", "drivemcp.googleapis.com", "gmailmcp.googleapis.com", "people.googleapis.com", "sheetsmcp.googleapis.com", "slidesmcp.googleapis.com", "tasksmcp.googleapis.com"]` |
| `slack` | `["mcp.slack.com"]` |

All three fields are absent for other login providers, no-descriptor catalog rows,
registered providers without hosts, and non-provider records such as cookies or
manual ids. An absent `hosts` means the vault has no host fact, never that any host
is allowed. An absent `invalid_key` is not the same as `invalid_key: null`.
The fields are read-time projections of provider or per-credential gateway settings.
Registered providers with a descriptor always serve `invalid_key: null`. Remote
records use the reading vault's own catalog and registry too; no descriptor fields
cross federation. `credential.get` (and its handle-based batch form) never serves
these fields.

`account_id` IS THE PROVIDER'S ACCOUNT IDENTIFIER AND ITS SHAPE IS THE PROVIDER'S CHOICE.
Treat it as an opaque string. It is stable per account and comparable to itself, and
nothing more: do not validate it against a pattern, do not compare values across
providers, and do not infer from one provider's shape what another's will be. For example,
OpenAI can serve a UUID, Google can serve an email address, and a Claude login can serve
two UUIDs joined with a colon.

A local Claude subscription login (`oauth:anthropic` or a labeled login, including
1-year tokens) uses lowercase `<account-uuid>:<organization-uuid>` as `account_id`.
One person in two organizations has two account ids. `person_id` is the account UUID;
`org_id` is the organization UUID. Both are optional top-level strings in get and list
replies, omitted when the vault has not established the pair. A replacement sign-in into
a different organization changes `account_id`. Legacy logins may still have only a bare
account UUID until the vault can read and confirm their profile. Logins served from another
computer's vault omit `person_id` and `org_id`; they still carry the combined `account_id`
when known by that vault. `credential.status` is health-only and does not return identity.

A local ChatGPT sign-in (`chatgpt:openai` or a labeled login) keeps the token's
`chatgpt_account_id` as `account_id`: it names the Business workspace and remains the
value sent as the `chatgpt-account-id` header. The optional top-level `person_id` is
`chatgpt_user_id`, falling back to `user_id`, from the same
`https://api.openai.com/auth` claim in the served access token. Thus two people in one
workspace have the same `account_id` and different `person_id` values. Top-level `sub`
is a different identity and is never used. If the two user claims disagree, or a present
`chatgpt_account_user_id` is not exactly `<person_id>__<account_id>`, the vault omits
`person_id` rather than guessing. Absence means "not known yet", never "same person".
A re-login into a different seat on the same credential id changes `person_id`.

A shared login copy (a ChatGPT login whose home is another computer, received through
that computer's shared-login list) carries the `person_id` its home vault lists for the
login, on its `list_scoped` row and under the same `read` or `list` coverage as the other
identity fields. The copy has no `person_id` when the home sent none, either because the
home does not know the person yet or because it is an older vault that does not send one.
The receiving vault applies the same validation as for a local ChatGPT person id and drops
a malformed value, keeping the copy. A copy added by an operator with `remote add`, and
`credential.get`/`credential.get_scoped` on any copy, carry no `person_id`. Claude copies
never carry `person_id` or `org_id`. All copies retain `account_id` when known.

**A handle survives repair of the credential it names.** An operator repairing a dead
credential (`login --replace`, `put --replace`) resets it to `active` and bumps
`record_version` without touching the handles table, so a handle held across the repair
keeps resolving and starts serving the new secret. A consumer that paused on
`needs_reauth` resumes with the handle it already holds. A handle stops working only by
explicit revocation (`revoke-handle`, `revoke-all-handles`) or when the credential is
taken out of service (`invalidate`, `logout`), so a handle that stops resolving means
someone withdrew it, never that the credential behind it was fixed.

For other credentials, the following optional levers control refresh. For token keys,
see below.

- `force_refresh: true` — exchange before serving if the login can be renewed.
  A record with no refresh adapter still serves its stored secret, and so does a login
  that can't be renewed (Devin, DigitalOcean, a 1-year Claude token, or an MCP login
  without a refresh token). Asking for a fresh token never ends such a login. Once its
  known end has passed, a read answers `needs_reauth`; only a 1-year Claude token is
  served until a consumer reports a refusal. The end is compared with the clock at each read
  and never stored as a state. `credential.status`, `credential.list_scoped` (for a caller
  with `list` or `read` access), `connectors.list`, `admin.status` and the list for the person's other computers show
  `needs_reauth` by the same comparison.
- `min_ttl_ms: <n>` — exchange if the token has less than `n` remaining.

`min_ttl_ms` is evaluated **only when you supply it**. There is no implicit floor, and
the refusal (`ttl_unsatisfiable`) fires only after a real exchange has proven the demand
unmeetable — never speculatively.

**Caching.** Do not keep a persistent fallback copy of a served credential. A consumer may
hold a short-lived in-memory copy of the token it needs for in-flight calls, keyed by
`record_version`, and must discard it when `record_version` changes or a read answers
`needs_reauth`. When the vault is unreachable, retry the route and the read a bounded number
of times, then fail clearly.

### Token key reads

For a `token_key` record, `credential.get`, its handle-based batch form, and
`credential.get_scoped` return a JWT as ASCII bytes, never the stored key fields.
`expires_at_ms` is the served JWT's `exp` × 1000, including on a cache hit.
Minting does not advance `record_version` or the connector inventory version.
The reply omits `project_id`, `account_id`, `person_id`, `org_id`, `email`, and `org_name`. Status reports
the credential's state, not the lifetime of a particular JWT.

A new token key has no default groups. A module or plugin needs an exact `read`
grant for the key, or a flow grant bound to the entry for `secret.use`. A group
grant such as `connector` does not reach an ungrouped key. Existing keys keep
their stored groups. Settings-only access cannot read a token key. Each read is
pinned to the record incarnation admitted before authorization: a replacement
during the read gives `not_found`, not a token of the replacement. `get_scoped` projects the token
key's catalog `hosts` and `auth` with `invalid_key: null`. For App Store Connect
the receiving host is `api.appstoreconnect.apple.com` and the descriptor is
`{"header":"authorization","scheme":"bearer"}`.

Only `credential.get_scoped` accepts `scope`, a wire-only optional list of 1–16
distinct strings of at most 512 bytes each. Each entry is `<METHOD> <path>`;
methods are `GET`, `POST`, `PUT`, `PATCH`, and `DELETE`, and each path follows the
vault path grammar (no query or fragment). The vault checks this grammar before
authorization. A present `null`, an empty list, or any malformed entry returns
the transport Error `invalid_params`. A well-formed list is sorted bytewise and
becomes the JWT's `scope` claim. If omitted, the claim is absent. After
authorization a scoped request for a remote copy or other record kind gets
`scope_unsupported` without calling a remote vault.

App Store Connect JWTs use `ES256`, with `kid` from the key and `typ: "JWT"`.
Claims are `iss`, `iat` (whole seconds from the vault clock), `exp` (`iat + 1140`),
`aud: "appstoreconnect-v1"`, and optional `scope`. The vault reuses a token only
while its remaining life is strictly greater than both 300,000 ms and any
`min_ttl_ms` supplied. A demand above 1,080,000 ms is refused before minting.
`force_refresh` on a handle read asks for a mint instead of reuse.

Identical in-flight mints share a result by credential, incarnation and sorted
scope. The vault permits 60 mints per credential in a sliding 60,000 ms window;
the window starts empty after restart. An unscoped token is sealed to its
credential id, incarnation and expiry and can be reused after restart. A
stored token that fails authenticated decryption is treated as absent. The
vault keeps narrowed tokens only in memory, evicting least recently used tokens
past 64 per credential or 1,024 overall. Deletion, replacement and leaving
`active` discard kept tokens.

Each committed mint writes one `token_key_mint` audit row. Its `credential_id`
is the id plus `|scope:` and the compact sorted JSON scope array when narrowed;
any request query is removed. `payload_hash` is the keyed fingerprint of the
decoded JWT payload bytes. The actor is the admitted scoped principal (with
`enrolled:` prefix for enrolled callers) or `conn-<channel>` for handle reads,
including the batch form. A shared mint names its starting caller. A cache hit
writes no mint row, and an audit failure serves and keeps no newly minted token.

### `credential.list_scoped`

`credential.list_scoped` takes `params: {}` for the ambient principal, or
`params: { "enrollment_token": "<token>" }` for an enrolled principal, and returns
`{ "result": { credentials, grants, grant_tuples, view } }`. The only accepted param
is the optional `enrollment_token`; unrelated fields, including filters and `token`,
are `invalid_params`. `token` is not an alias for `enrollment_token`.
Rows are sorted by id. `categories`, lifecycle `state`,
`record_version`, derived `type`/`serves`, and the caller's covering `operations` are
non-secret; no credential payload is returned. Identity and `refresh_adapter` are
projected only when the caller holds `read` or `list` for that row, never for a row it
reaches only through `sign` or `open`. `operations` names every covering operation,
including `list`; decode it as an open set of strings.

`operations` is an **authorization fact**: it says which of this caller's grant rows cover
the id. It does not promise that the sealed record kind or lifecycle state can serve that
operation; record-level refusals such as `kind_not_signable` still apply after coverage.
`grant_tuples` returns the caller's own `{selector_kind, selector, operation}` rows and
`grants == grant_tuples.length`. `view` is the deterministic SHA-256 validator over the
returned rows and tuples; changes outside the caller's visibility do not move it.

The list is never shortened for a passing reason. After a start, and after a change of the
bus account, the vault doesn't know yet which permissions were removed in the meantime. If
a `read` or `list` permission of the caller has to wait for that, the call waits up to
2 seconds and then answers `grant_revocations_pending` (transient): keep the rows you have,
and ask again. Permissions from the command line and declared grants never wait.

`org_id` is also an optional top-level string on local API-key rows with read or list
coverage. It is omitted when unknown, not returned as null. It identifies the provider
organization, not the credential's account, and does not change `account_id`.
The daemon learns it for Anthropic API keys from `anthropic-organization-id` on a
successful models probe. The value is 1 to 128 bytes and contains only ASCII
letters, digits, `-`, `_`, `.`, and `:`. The observation applies only to that
credential version and incarnation. It neither rewrites the sealed record nor
changes the credential's state on a failed probe. If the caller can see the learned
organization, `auth.watch_scoped` signals the new `view` and the caller can re-list.
Rust client 0.16.0 exposes `org_id` and TypeScript client 0.23.0 exposes `orgId`.
Both accept omission; a present invalid value (including null) makes the Rust row
undecodable and the TypeScript listing invalid.

### Provider metadata, plan tier and authentication method

Two provider-id fields answer different questions:

| Field | Meaning |
|---|---|
| `provider_ids` | Stored routing ids, per credential, in ascending byte order; `[]` when unset. |
| `fusiform_provider_id` | One Fusiform provider id per provider row, projected at read time from the API-key catalog row, login catalog row or provider registration, in that order; omitted when unmapped. |

Apps join to Fusiform's provider card (name, logo and docs) and plan prices on
`fusiform_provider_id`, not on the routing `provider_ids`. Subscription logins use
the following catalog mapping, including labeled ids and remote copies. Company
AI gateway rows omit the field.

| Login catalog key | `fusiform_provider_id` |
|---|---|
| `anthropic` | `anthropic` |
| `openai` (ChatGPT) | `openai` |
| `xai` | `xai` |
| `github-copilot` | `github-copilot` |
| `kimi` | `kimi-code-plan-global` |
| `meta` | `meta` |
| `google` (Gemini CLI) | `google` |
| `antigravity` | `google` |
| `gmail`, `cursor`, `devin`, `snowflake`, `digitalocean` | Omitted; no confirmed mapping. |

Every `credential.list_scoped` row carries its stored `provider_ids`.
`ck auth put` and API-key or subscription `ck auth login` store the catalog row's
defaults at creation when no `--provider-id` is given. Explicit ids win over defaults;
replacement preserves an existing set. Existing records are never automatically
remapped. The vault never derives these ids at read time from the credential id,
catalog, adapter, or `serves`. `ck auth provider-report` compares stored ids with the
current table without changing any record, taking no writer lease.
New OpenAI API keys (`apikey:openai` and `apikey:openai:<label>`) default to
`provider_ids: ["openai-platform"]`. ChatGPT sign-ins (`chatgpt:openai` and labeled
variants) still default to `provider_ids: ["openai"]`. The API-key row still lists
`serves: ["openai"]` and `fusiform_provider_id: "openai"`.

The OpenAI and Google API-key rows default to both `llm-provider` and
`media-provider`; ElevenLabs defaults to `media-provider` alone. The 302.AI, Abacus,
AIHubMix, AI/ML API, Alibaba, Alibaba (China), Alibaba Token Plan, Alibaba Token
Plan (China), DigitalOcean, Eden AI, FastRouter, Vertex (express mode), Kenari,
Kilo Gateway, Merge Gateway, NaN, NEAR AI Cloud, Poe, Qiniu, Regolo AI, Requesty and
StepFun (China) rows
(`302ai`, `abacus`, `aihubmix`, `aimlapi`, `alibaba`, `alibaba-cn`,
`alibaba-token-plan`, `alibaba-token-plan-cn`, `digitalocean`, `edenai`,
`fastrouter`, `google-vertex`, `kenari`, `kilo`, `merge-gateway`, `nan`, `nearai`,
`poe`, `qiniu-ai`, `regolo-ai`, `requesty`, `stepfun-cn`) also default to
both. These are the media rows. Routing stops choosing a media key
its consumer reported unfunded, and lifts that after a successful run. Category
defaults apply to creation, not existing records or replacements with stored categories.
Consumers join on exact provider-id equality, with no fallback. `serves` answers which
model vendors are reachable; `provider_ids` answers which catalog providers the operator
assigned to this credential. They are not interchangeable.

List rows carry `hosts` exactly when `credential.get_scoped` would serve `hosts`
for the same record: a nonempty array of exact receiving host names from this vault's
gateway settings, catalog or registry, in served order. Otherwise the field is
omitted, not null or `[]`. This applies equally to local and remote rows, including
labeled ids. Like the descriptor, it is a read-time projection, never a stored
routing fact. A home sends no hosts and no descriptor. For a shared copy, the vault
derives them itself, from its own catalog or, for a generic MCP login, from the server
URL described next.

For a generic MCP login, `hosts` contains only the host of its server URL. Generic and
built-in MCP login rows disclosed with read or list coverage also carry `resource`:
the exact OAuth server resource URL, including its path. It is omitted on other
credentials and on rows the caller can neither read nor list. A resource change moves
the `view` used by `auth.watch_scoped`; watch notices still carry only digests, so
consumers re-list to read the URL.

A shared copy carries the same `resource` and `hosts` as the login on its home. The URL
of a built-in MCP login comes from this vault's catalog. Only a generic MCP login
itself knows its URL, so the home sends it on the [shared login list](#hub-login-lists)
and this vault stores it with the copy after checking it. The copy omits both members
while its URL is not known: when the home is too old to send it or sent an unusable one,
or when the copy was added by hand with `ck auth remote add`, because the token reply
that command uses names no server. The URL describes the login and grants nothing: the
home still decides every token request, and an app must still compare the exact URL.

`ck auth list --json` includes the same URL on local MCP rows. It lists no shared
copies, so read a copy's URL from `credential.list_scoped` or `connectors.list`.

Three additive fields are present on every current row:

- `provider`: the vault's **service name**, not a routing provider id (for
  example `zai`, `kimi-for-coding`, `ollama-cloud`). API-key and login rows use the
  same catalog match that stamps categories, including labeled accounts. API-key
  services registered by the operator with `ck auth provider set` are also named,
  including labeled keys; the fixed catalog always wins. An unregistered unknown
  row is `null`. Consumers must use this field, not split the credential id.
- `incarnation`: the stored random per-row identity. Replacement and refresh keep
  it; removal followed by re-creation changes it, even when other metadata is equal.
  A row this vault reads from its home vault carries this vault's own registration
  of it, so `ck auth remote remove` followed by `ck auth remote add` changes it.
- `plan_tier_observed_at_ms`: the first proven observation of the effective current
  `plan_tier`, in Unix milliseconds, or `null` when unknown. Detection uses the
  detection instant. A Claude profile fetched after token renewal waits in a durable
  side table until the next token commit; its detection time, not that later commit
  time, is the time used when its tier becomes effective.
   Same-value refreshes and date-only operator edits do not move it. An operator tier uses its initial `set-plan` commit
  time; clearing the override restores the detected value's time. Like the tier,
  this time requires read/list coverage; sign/open-only rows carry `null`.

`plan_tier_since_ms` is an optional effective start in Unix milliseconds for an
operator-set tier (migration 44). It is emitted only when the effective tier source
is `operator` and the operator supplied a date, and only on account-identity rows
with read/list coverage. Otherwise the key is omitted. Consumers price from
`plan_tier_since_ms` when present, falling back to `plan_tier_observed_at_ms` when
absent. It is not a detection or token-refresh time. Both clients decode it as an
optional non-negative integer; a present wrong type refuses decoding, as with the
other plan fields (row-local in Rust, whole-reply in TypeScript).

Migration 44 adds nullable `since_ms` columns to both `credential_plan_tiers` and
`remote_record_plan_tiers`, without backfill. Remote operator assertions belong to
this computer and are not sent to the home vault; no federation wire field changes.

Migration 36 adds nullable times for operator assertions and remote detections.
Local current-value detection times are sealed beside the existing detection
metadata. No old time is backfilled: existing records stay unknown until their
tier next changes. Reasserting an unchanged operator value is still a no-op.
Both clients decode these three fields as optional; omission by an older vault and
explicit `null` both mean absent. The TypeScript names for them are `provider`,
`incarnation` and `planTierObservedAtMs`; Rust uses the wire spellings on
`ListedCredential`. The Rust client applies the same null-is-absent rule to
`plan_tier_since_ms`, `person_id`, `org_id` and `github_app`.
`ck auth list --json` includes the same fields (and nulls), including
`plan_tier_since_ms`, in each ordinary row.
Gateway rows additionally carry `base_url` and `headers`.

`charge_basis` (`metered_api` or `subscription_included`) and
`charge_basis_source` (`override`, `plan` or `method`) are optional. Both are
omitted when unknown or when the caller can neither `read` nor `list` the row.
`ck auth list --json` carries the same fields when known. The Rust client uses
the wire spellings; the TypeScript client uses `chargeBasis` and
`chargeBasisSource`. Both decode an absent or unrecognised value as unknown.
Only `subscription_included` means an app may skip its spend check.

`charge_allowance` is `{ "amount": "1000", "unit": "request" }` when the local
credential's `metered_api` override has a monthly free allowance. It is omitted
otherwise, including on rows the caller can neither `read` nor `list`. It is
never `null`. `ck auth list --json` carries the same member when present. The Rust
client has it as `charge_allowance`, the TypeScript client as `chargeAllowance`. The
vault stores the setting; it does not count usage or apply the credit.

The vault uses the credential override first. Otherwise, it looks up the exact
`(fusiform_provider_id, plan_tier)` in Model Catalog's `plan_charge_basis`
timeline, then `(fusiform_provider_id, auth_method)` in `charge_basis`. The
latest claim in force starts at `established_at_ms` inclusive and ends at
`until_ms` exclusive, if supplied. An unknown basis falls through, just like
an absent claim; it does not restore an older claim for the same key. The vault
never infers billing from a price or a display name. It reads a saved copy of
the claims, not the network, when listing. Before using that copy, it checks
Model Catalog's trust file (see the operator runbook). Claims that were withdrawn,
or whose trust can't be checked, are treated as absent, so both fields are omitted
unless there is an override. Watches fire when this changes. `credential.get_scoped`
is unchanged.

`token_ends_at_ms` is the optional end date of a local login that the vault can't renew, as
a signed integer in Unix milliseconds: a long-lived Claude token, a Devin or DigitalOcean
login, or a generic MCP login whose server gave no refresh token. The vault serves a Claude
token after that date until Anthropic refuses it. Every other such login is over then: the
next read answers `needs_reauth`, and the vault's health already counts it as needing a new
sign-in, while `state` stays `active` until that read. A login whose id names another
provider than the one it is from has no date here, because its id would send the person
to the wrong sign-in; it needs a new sign-in from its first read after the end. The date appears only when the vault has an end-date row matching the credential's incarnation and record version and the caller may `read`
or `list` the credential. Reduced projections (such as sign/open-only), remote copies,
and refreshing logins omit the field rather than returning `null`. A vault gives logins
stored by an earlier release their date once, shortly after its first start. The date is
part of the listing's `view` digest, so a watch gets one notice then. `ck auth list --json` carries the same integer when present
in the operator inventory. The Rust client exposes `token_ends_at_ms`; TypeScript exposes
`tokenEndsAtMs` as a number, which may round dates outside JavaScript's safe integer range.

A response with both a dated and an undated row is recorded from the handler in
[`claude-token-v1/list-scoped.json`](../crates/credentials-module/tests/vectors/claude-token-v1/list-scoped.json),
alongside the connector, admin status, CLI inventory and fallback sign-in samples.

A local `github_app:<slug>` row covered by `read` or `list` carries
`"github_app": {"app_id": "12345", "slug": "<slug>"}` once a hand-added App's
refresh has recorded these values from the matched installation. A vault-created
App carries the pair from creation, plus `created_by: "vault"`, an integer
`created_at_ms` (Unix epoch milliseconds), and `agent` (the Fonso's registry id).
An App whose owner was recorded by an earlier release also keeps its attestation.
`created_by: "vault"` means the vault attests the owner; it does not specify how
the App was made. `created_at_ms` is when the owner was recorded.
The three attestation members are either all present or all absent; the Rust
client rejects partial or ill-typed attestations. `app_id` is the App's ID, not
the installation's ID, and is a canonical decimal string (`[1-9][0-9]*`).
`slug` is the suffix of the credential ID. Refresh never changes an attested
identity, however it was attested. For hand-added Apps without an attestation,
refresh without valid App metadata keeps the recorded pair. The member is omitted before a hand-added App records a pair,
after an admin overwrite until a refresh records a new pair, on rows reached
only through other operations (including `policy_token`), and on remote rows.
The webhook companion does not appear in credential inventory.

`auth_method` is `gateway` when the credential has gateway settings; otherwise it is
derived from the unsealed record's `(CredentialKind, refresh_adapter)`.
It is present only on read/list-covered rows when the table below yields a value; otherwise
the key is omitted, never null or `""`. Sign/open-only rows remain sealed and omit it,
including rows with corrupt envelopes; their stored `provider_ids` are still returned.
A read/list row already quarantined as `state: "corrupt"` is listed the same way, sealed
and without identity, so one quarantined credential never hides the rest of the listing.
An unseal/decode failure on a read/list row still stored as readable fails the whole
snapshot with `store_error`: that is corruption the vault hasn't recorded yet.

The closed values are `apikey`, `chatgpt`, `antigravity`, `oauth`, and `gateway`.
Adding a value is a breaking wire change and requires a breaking client bump
(minor while the client is 0.x).
Unlike the id-derived `type`, this field never parses the id and does not rewrite `type`
or `refresh_adapter`. Both `chatgpt:openai` and `oauth:openai` store adapter `openai` and
report `chatgpt`; antigravity still has `type: "oauth"`.

| Credential kind | Stored refresh adapter | `auth_method` |
|---|---|---|
| `ApiKey` with gateway settings (takes precedence) | absent | `gateway` |
| `ApiKey` | absent or any string | `apikey` |
| `Oauth` | `anthropic` | `oauth` |
| `Oauth` | `openai` | `chatgpt` |
| `Oauth` | `google` | `oauth` |
| `Oauth` | `google-workspace` (login id `oauth:google-workspace[:<label>]`) | `oauth` |
| `Oauth` | `slack` (login id `oauth:slack[:<label>]`) | `oauth` |
| `Oauth` | `xai` | `oauth` |
| `Oauth` | `kimi` | `oauth` |
| `Oauth` | `meta` | `oauth` |
| `Oauth` | `cursor` | `oauth` |
| `Oauth` | `github-copilot` | `oauth` |
| `Oauth` | `hosted-mcp` (Notion, Linear, Atlassian, Canva, Stripe, Vercel, Figma and Supabase) | `oauth` |
| `Oauth` | `mcp` (remote MCP at an operator-supplied URL) | `oauth` |
| `Oauth` | `antigravity` | `antigravity` |
| `Oauth` | `github_app` | omitted |
| `Oauth` | `devin` | omitted |
| `Oauth` | `digitalocean` | omitted |
| `Oauth` | `snowflake` | omitted |
| `Oauth` | absent or any other string | omitted |
| `Dsn`, `Cookie`, `Opaque`, `SigningKey`, `KemKey` | anything | omitted |

Google Workspace login uses the operator's Desktop OAuth client and the
`google-workspace` refresh adapter. Its default categories are `connector` and the
derived family `google-workspace-native`. It has no `serves` or Fusiform provider
id, and stores Google's `sub` as `account_id`.
`email` is set only when verified by Google. Slack login uses the operator's
internal Slack app, the `slack` refresh adapter and the `connector` category.
`credential.list_scoped` and local `connectors.list` include `scopes` for these
own-client sign-ins and for MCP sign-ins, generic and hosted: a sorted array
without duplicates of the granted OAuth scopes from the token response.
`list_scoped` includes them only
with `read` or `list` coverage; other records omit the field. `get_scoped` serves
only the access token, with the login descriptor in § 5. Neither the
refresh token nor the sealed client is served. A local digest of the client id
lets the CLI detect a different client before opening a browser; no read reply
includes the digest.
The list view appends byte 13, a u32 scope count, and each length-framed scope in
order only when `scopes` is present.

For an MCP sign-in, `scopes` is what the server granted, never merely what the vault
requested. A token reply names the grant in `scope`, separated by spaces. A reply
without `scope` grants what was requested (RFC 6749 section 5.1). The member is
absent when the vault doesn't know the grant: nothing was requested or named, the
reply's `scope` was no valid scope string or was longer than 1024 names or 32 KiB,
or the sign-in is older than this member. An empty string at sign-in is a grant of
nothing, `[]`. A token refresh keeps the grant, except when its reply names at
least one scope: then that is the grant, also for an older sign-in. A shared copy of a
sign-in on another computer has no `scopes`.

Both listings include `signed_in_at_ms` on local OAuth sign-ins, under the same
coverage rule: when a person's sign-in was saved here, the first one or a
replacement, in Unix milliseconds by the vault's clock. It covers every OAuth
provider, from the desktop and the terminal. A token refresh, a metadata edit, a
failed sign-in and `ck auth reactivate` keep it, although some of them raise
`record_version`. So a changed value means that the person signed in again, even if
the scopes are the same. The member is absent on sign-ins older than itself, on
copies, on keys, and after `ck auth import` or an accepted transfer stored the
tokens, also when that replaced a sign-in. The Rust client reads it as
`signed_in_at_ms`, the TypeScript client as `signedInAtMs`.

`credential.list_scoped` marks a shared copy with `shared_copy: true`. This vault must reach
the computer that holds the login to fetch a token, whether or not that login can be renewed.
Prefer a local login for the same account if one is available. The member is absent on local
rows, never `false`. Older vaults omit it even on copies, so absence alone does not prove a
login is local. The mark is independent of the operation the grant allows. It names no
computer: `connectors.list` has `home_computer` for
people. The Rust client reads it as `shared_copy`, the TypeScript client as `sharedCopy`; a
value that isn't a boolean makes both drop the row as undecodable. The member adds no bytes to
`view`, because a login that becomes a copy, or stops being one, gets another `incarnation`,
which does. The [`shared_copy` case](../crates/credentials-module/tests/vectors/list-scoped-v2.json)
shows a copy beside a login of this computer with the same account.

`same_key`, when present, is exactly 32 lowercase hexadecimal characters. It is an
opaque reference for comparing the **current shared item** across vaults. It is not
an account ID, a fingerprint of a credential's value, a stable key for history, or
evidence of any grant. Compare only present, valid references; do not fall back to
matching by name. `read` or `list` must reach the row. The field is absent (not null)
when identity is uncertain, including for local-only, unbacked or corrupt rows,
and for vault-held signing, KEM and token-minting keys, GitHub Apps, and standalone
static items that have not joined sync.

- For a static credential, take the first 16 bytes of SHA-256 over
  `b"ck-list-same-key/item/v1\0" || ASCII(item_id)`, then lowercase hex-encode them.
  The input ID is the validated 32-lowercase-hex sync item currently backing that
  credential, not an item selected by name or by equal value. Different candidates
  in a conflict can back the same name on different computers and have different
  references. A new version of the same item keeps the reference; a new item ID
  changes it. Retired and ambiguous backings are not disclosed.
- For a shareable sign-in, take the first 16 bytes of SHA-256 over
  `b"ck-list-same-key/login/v1\0" || ASCII(home_member) || b"\0" || UTF8(credential_id)`,
  then lowercase hex-encode them. Use the full `fed-computer:` member ID of the
  home, with its validated 32-lowercase-hex suffix, and the full credential ID at
  that home. The home and its borrower can then name the same sign-in without
  hashing account information, token material or any other secret.

Older vaults omit the field. The Rust client exposes `same_key`; the TypeScript
client exposes `sameKey`. Both treat a present malformed value as an undecodable
row without dropping the other rows.

Provider-id and tier edits do not bump `record_version`: observers use `view`. Its domain stays
`claustrum.list_scoped.view.v1`. Inside each credential frame, immediately after the
`org_name` optional-string frame, append a u32 provider-id count and each string-framed id
in ascending byte order, then `auth_method` as an optional string, then `plan_tier` and `plan_tier_source` as
optional strings, then `provider` as an optional string, `incarnation` as a string,
and `plan_tier_observed_at_ms` as an optional decimal-string frame. Only when
`plan_tier_since_ms` is present, append byte 3 and its length-prefixed decimal
string. No bytes are appended for an absent date, preserving existing undated
views. After the condition extension (byte 4), if present, append byte 5 and
length-prefixed strings for `github_app.app_id` and `github_app.slug`, in that order,
only when `github_app` is visible. If it carries attestation, append byte 6 and
length-prefixed strings for `created_by`, `created_at_ms` in decimal, and `agent`,
in that order. An absent identity or attestation adds no bytes of its own.
Then, only when `same_key` is present, append byte 17 and a length-prefixed
`same_key` string. Its next frame always begins with 0 or 1, so it cannot be
mistaken for this extension. A row without `same_key` adds no bytes for it.
Next frame `fusiform_provider_id` as an optional string (byte 0 while unmapped), then `hosts`:
byte 0 when absent, or byte 1, a u32 host count, and each host as a length-prefixed
string in served order. The absent optional frame is used whenever the JSON key is
omitted, never an empty string. After `hosts`, append byte 7 and a length-prefixed
`org_id` string only when `org_id` is present. Rows without `org_id` add no bytes
and retain the same view framing. After that, append byte 8 and a length-prefixed
decimal string only when `token_ends_at_ms` is present. Then append byte 9 and a
length-prefixed `person_id` only when present. Then append byte 10 and a length-prefixed
`resource` only when present, byte 11 and a length-prefixed `charge_basis` only when present,
and byte 12 and a length-prefixed `charge_basis_source` only when present. Scoped
rows with `scopes` append byte 13, a u32 count and each length-prefixed scope in
served order. Only rows with `charge_allowance` append byte 14, followed by its
length-prefixed `amount` and `unit` strings, in that order. Only rows with
`signed_in_at_ms` append byte 15 and its length-prefixed decimal string. After that, append
byte 16 and the length-prefixed decimal `record_version` only for local records whose
record-derived `auth_method` is `apikey` or `gateway` and which have no renewal adapter.
Do not infer the method from the id or categories. Remote copies and rows without a decoded
record, including corrupt rows whose gateway settings still supply a method, add no bytes
for this extension. A committed override,
allowance change or catalog copy wakes `auth.watch_scoped` when a covered row's
digest changes.
The watch also recomputes when a winning claim on a covered row reaches its `until_ms`.
Notices stay digest-only, and rows with unknown billing add no bytes. Adding the provider-id count and the auth-method
presence byte changed every nonempty view once, even when provider ids and methods
were unset. Empty views were unchanged. Subsequent edits move only views whose
returned rows include that credential. A committed registry
hosts change moves the affected view and wakes `auth.watch_scoped` through the store's
committed-write notification path; a token-only refresh does not. Catalog host changes
arrive with a new binary and appear in the watcher's initial snapshot.

The TypeScript client 0.8.0 exposes `providerIds`, optional `authMethod`, optional
`planTier`, and optional `planTierSource` (`operator` or `detected`). An absent source
means unknown, including replies from older vaults. A present null or unknown source
refuses the whole reply. Absent `provider_ids` decodes as `[]` for older vaults; present null, non-array
or non-string-element values refuse the whole reply. Any string element is accepted.
Present null, non-string, empty or unknown `auth_method` also refuses the whole reply.
Absent `plan_tier` means unknown and decodes as `undefined`, including against vaults
without migration 16. Present non-string or syntactically malformed tiers refuse the
whole reply with `invalid_response`, just like malformed provider metadata. The 0.8.0
minor bump changes an exported type.

The Rust client `cortexkit-claustrum-client` 0.1.0 exposes `provider_ids` and optional
`auth_method` on `ListedCredential`. It retains the supervised consumer's row-local
decoding: malformed credentials are skipped into `undecodable_credentials`, not logged
by the library. Grant tuples require non-empty string `selector_kind`, `selector` and
`operation`; malformed tuples are skipped into `undecodable_grants`, leaving healthy
tuples available. This differs from the TypeScript client's whole-reply refusal above.

### Company AI gateway credentials

A gateway credential is one sealed API key and non-secret, per-credential settings.
It is created atomically by the create-only `admin.gateway_create` op, never by an
`admin.store` fallback. It uses `v: 2` without the local mark, or `v: 3` with
optional `this_computer_only` as described below. Its id is
`apikey:<provider-id>[:<label>]`, its kind is
`ApiKey`, and it has no refresh adapter. Its sole provider id is
`<fusiform-id>-gw-<slug>`, equal to the service part of the id. The prefix is one of
the 16 model-vendor Fusiform ids, split at the first `-gw-`; the slug is 1–32 bytes,
starting with a lowercase ASCII letter and continuing with lowercase letters,
digits or hyphens. `serves` is the prefix's model vendor (for example,
`moonshotai-gw-x` serves `["moonshot"]`), not a parsed routing instruction.

Creation assigns exactly `["llm-gateway"]`, never `llm-provider`. **Category
membership is not a gateway discriminator:** operators can also assign an ordinary
API key to `llm-gateway`. Readers select gateway rows by `auth_method: "gateway"`
in listings, and by a present `base_url` in `credential.get_scoped`. A service name
containing `-gw-` alone does not make an ordinary key a gateway.

For a local gateway, `credential.get_scoped` serves these top-level fields together:

- `base_url`: the API root (scheme, host, optional port and path prefix).
- `auth: {header, scheme}`: the configured lowercase header and `bearer` or `raw`.
- `hosts`: exactly the base URL's host without its port, including brackets for
  `[::1]`. `credential.list_scoped` serves the same single host.
- `headers`: a name-to-value object of fixed non-secret headers, in ascending byte
  order by name. It is always present, including `{}` when none were configured.
- `invalid_key: null`: no key-check observation is made at enrollment.

Settings override both catalog and registry descriptors. A read serves settings
only for the incarnation of the record whose key it read; removal and re-creation
cannot pair an earlier key with later settings and instead answers `not_found`.
Non-gateway replies omit `base_url` and `headers` entirely, never sending nulls;
their existing descriptor bytes are unchanged. Remote records retain the catalog
and registry descriptor lookup and never acquire gateway fields. Gateway list rows
have no `fusiform_provider_id`. Admin inventory and `ck auth list --json` append
`base_url` and `headers` only to gateway rows, preserving existing keys and order.
The human list shows the base URL and fixed-header names, not their values.

Normal form is checked by the shared core validator: lowercase URL scheme and host,
no trailing slash, lowercase header names, trimmed header values, and strictly
ascending, unique header names. The CLI normalizes input; the store refuses
non-normal-form input rather than repairing it. The URL is at most 512 bytes,
contains no query, fragment, user info, percent encoding or dot path segments, and
does not end in `/messages` or `/v1/messages` (ASCII-case-insensitive). `https`
accepts a lowercase DNS name or the exact loopback literals `127.a.b.c` and `[::1]`;
`http` accepts only those literals or exact `localhost`. DNS labels follow the
registry's lowercase label grammar, with no empty labels or trailing dot; the last
label cannot be all digits or `0x` followed by zero or more hex digits. IPv4 parts
are decimal 0–255 without leading zero; other IP spellings are refused. A port is
1–65535 in 1–5 decimal digits without leading zero, and an explicit default port
is preserved. Auth and fixed-header names are 1–64-byte lowercase HTTP tokens.
There are 0–8 fixed headers; each value is 1–1,024 bytes of ASCII 0x20–0x7E without
surrounding spaces, and must not parse as a JSON object or array. Fixed headers
cannot use the auth header name, `host`, `content-length`, `transfer-encoding`,
`connection`, `keep-alive`, `proxy-connection`, `te`, `trailer`, `upgrade`, `cookie`,
`authorization`, `proxy-authorization`, or `x-api-key`. These guards do not prove a
value is non-secret; that remains the operator's responsibility.

Settings are fixed until removal and re-creation. Replacing the key keeps settings,
categories and provider ids, but refuses a non-API-key kind or refresh adapter.
Category/provider changes refuse; requests resulting in the current set remain
silent no-ops. Reclassification skips gateways, even when forced. An ordinary
credential cannot acquire a provider id containing `-gw-` through `set` or `add`;
`remove` can repair an old stored id. Registered-provider defaults cannot contain
that marker, nor can a registered service name.

**Creation receipt and the model-coverage note.** On the online
`admin.op` route only, a committed `admin.gateway_create` normally answers
`{"result":{"stored":true}}`. After that commit has returned and released the
credential's per-credential admin lock, if the daemon has an outbound client
attached it asks Model Catalog `catalog.get` on the `fusiform` tool-provider
route, with a 2-second overall deadline and these tool arguments:

```json
{"provider_id":"<vendor-fusiform-id>","auth_method":"gateway","fact_prefixes":["limit.context"]}
```

Only Model Catalog's `no_coverage` refusal (a route-channel Error frame) adds the
optional member `"gateway_model_coverage": "none"`:

```json
{"result":{"stored":true,"gateway_model_coverage":"none"}}
```

Every other answer omits the member: a models response, `unavailable` (either a
Model Catalog refusal code or a transport failure), any other refusal code
(including `catalog_withdrawn` and `bad_request`), a refused route, an unreadable
or non-JSON reply, no outbound client attached, or the deadline passing. The key
is already committed and the operation still succeeds (`stored: true`, exit 0 on
`ck auth put`); the check writes nothing and never fails or rolls back the write.
A refused creation and every non-`admin.gateway_create` operation omit the
member and send no Fusiform query. The desktop's `gateway.create` answers
`{id, incarnation}` and carries `gateway_model_coverage` under the same rule from vault 0.7.0
on. `operator.op` (which refuses `admin.gateway_create`) and phone `manage.*` replies never do. `ck auth` decodes the `admin.op` `Response`
body and its `result` member as untyped JSON rather than a closed struct, so an
older CLI ignores the member from a new daemon and a new CLI treats an absent or
unrecognized member from an older daemon as silence.

On `ck auth put` with gateway flags (create-only), the CLI prints `created <id>` on
stdout as before. Only when `result.gateway_model_coverage` is exactly `"none"`
does it also print one sentence on stderr (advice on stderr, verdict on stdout, as
for other post-create notes):

```text
Note: no model uses <vendor display name> gateway keys yet, so this key has no effect until the model list supports them.
```

The display name is `ModelVendor::display_name()` of the model-vendor catalog
row that the gateway's provider id resolves to (for example `openai` -> `OpenAI`
or `moonshotai` -> `Moonshot AI`). The exit status stays 0. Offline (no daemon),
`ck auth login` gateway creation, unknown or covered answers, and key replacement
never print this note.

Every refusal below leaves the credential, version, incarnation, settings,
categories, provider ids and audit log unchanged. A refused creation writes none
of them. The admin refusal envelope gains no fields. The first two codes carry
`rule=<token>` in the message and never echo a header value.

| Operation / refused input | Code | Rule or reason |
|---|---|---|
| Creation: wrong id shape | `invalid_gateway_settings` | `rule=credential_id` |
| Creation: non-API-key kind or refresh adapter | `invalid_gateway_settings` | `rule=kind` |
| Replacement: non-API-key kind or refresh adapter | `gateway_fixed` | `rule=kind` |
| URL shape, host or port | `invalid_gateway_settings` | `rule=base_url` |
| URL endpoint suffix | `invalid_gateway_settings` | `rule=base_url_path` |
| URL over 512 bytes | `invalid_gateway_settings` | `rule=base_url_length` |
| Auth header or scheme | `invalid_gateway_settings` | `rule=auth` |
| More than 8 headers | `invalid_gateway_settings` | `rule=header_count` |
| Header name grammar, length, ordering, repeat or refused name | `invalid_gateway_settings` | `rule=header_name` |
| Header value bytes, length or JSON | `invalid_gateway_settings` | `rule=header_value` |
| Category change | `gateway_fixed` | `rule=category` |
| Creation: provider count, shape, prefix, slug or service mismatch | `invalid_gateway_settings` | `rule=provider_id` |
| Provider-id change | `gateway_fixed` | `rule=provider_id` |
| Ordinary key's added id or registered default contains `-gw-` | `invalid_provider_id` | `rule=reserved` |
| Registering a service containing `-gw-` | `invalid_service_name` | none |
| Federation transfer | `transfer_ineligible` | `reason: "gateway"` |

Gateway keys never leave the vault through federation. Remote reads under exact or
category grants answer `not_found` (diagnostic `ineligible`), and peer watch rows
exclude gateways. The transfer refusal is the `Ineligible::Gateway` reason.

`ck auth put` accepts `--gateway-base-url`, `--gateway-auth-header`,
`--gateway-auth-scheme` and repeatable `--gateway-header name=value`, plus exactly
one `--provider-id`. Any gateway flag without the base URL, or with `--replace` or
`--expected-hash`, is a CLI usage error before any op. Without gateway flags,
explicit reserved provider ids, and any `--provider-id` on a marker service, are
also refused before sending an op. Inherited legacy reserved defaults are refused
before storing, naming the registered service and `ck auth provider set` repair.

Creation appends exactly two audit rows: the normal bare-id birth row holding the
keyed payload fingerprint, then `gateway_create` with null `payload_hash` and target
`gateway:<credential-id>|<digest>`. The digest is SHA-256 as 64 lowercase hex digits
over UTF-8 compact JSON of normal-form settings, with keys in this exact order:
`base_url`, `auth` (keys `header`, then `scheme`), `headers` (names ascending by
byte). There is no whitespace; strings use `serde_json` escaping. Provider ids and
the secret key are not digest inputs. The producer-pinned settings sample listed below
contains the input and expected digest.

#### Producer-generated gateway samples

TEST-ONLY samples in `crates/credentials-module/tests/vectors/` are generated by
the vault's real handlers and CLI, with hashes in `SHA256SUMS`:

| File | Coverage |
|---|---|
| `gateway-list-scoped-v1.json` | Gateway listing, including `hosts: ["[::1]"]`. |
| `gateway-get-scoped-v1.json` | Gateway key and descriptor with fixed headers. |
| `gateway-get-scoped-empty-headers-v1.json` | Gateway descriptor with `headers: {}`. |
| `get-scoped-non-gateway-baseline-v1.json` | Ordinary API-key reply, byte-identical to the pre-gateway capture. |
| `list-scoped-non-gateway-baseline-v1.json` | Ordinary API-key listing; only `view` differs from the pre-gateway capture, because it now includes the key's record version. |
| `gateway-list-json-v1.json` | `ck auth list --json` inventory rows. |
| `gateway-refusals-v1.json` | Every refusal row above, with code and rule or reason. |
| `gateway-settings-digest-v1.json` | Normal-form settings input and expected digest. |

Regenerate deliberately with these commands, run serially; never edit sample
bytes or hashes by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib tests::scoped_watch::gateway_scoped_vectors_are_producer_generated_and_pinned -- --exact --nocapture
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib admin_surface::tests::gateway_refusal_vectors_are_producer_generated_and_pinned -- --exact --nocapture
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --test cli_admin gateway_list_cli::gateway_list_json_vectors_are_producer_generated_and_pinned -- --exact --nocapture
```

The scoped generator checks ordinary reply bytes against the captured baselines
even in emission mode, so regeneration cannot silently replace the baseline. The release
tag `gateway-keys-vectors-v1` is immutable once created; it is applied only after
gateway credential support and these samples are on master and CI is green.

### `admin.set_providers`

Only the operator's master-key HMAC authorizes this op;
no route op, module,
or enrolled consumer can write provider ids. Request body:

```json
{"op":"admin.set_providers","v":2,"credential_id":"apikey:zai","mode":"add","provider_ids":["zai-coding-plan"]}
```

`mode` is `set`, `add`, or `remove`. Success returns `{"provider_ids":["zai-coding-plan"]}`:
the resulting set, sorted in ascending byte order, even when unchanged or empty.
`set` with `[]` clears; empty `add`/`remove`, adding a stored id, and removing an absent id
are successful no-ops. The set read, validation, write, and transition audit are atomic.
No envelope is opened or re-sealed, and refusals change neither metadata nor audit.

Checks run in this order: each requested id's `charset` then `length`, then request
`duplicate` (naming the second occurrence), then credential existence, then gateway
immutability and reserved-id checks, then resulting-set `count`. Ids must start with
a lowercase ASCII letter and contain only lowercase ASCII
letters, digits, and hyphens; length is 2–64 bytes. At most 32 ids may result. Count names
the first requested addition crossing the cap; removing more than 32 valid ids is allowed.
An unknown credential refuses with `credential not found` live (the store's NotFound
Display offline), including for empty lists. Other refusals use the permanent
`invalid_provider_id` code and exact `rule=`/`value=` text above. The admin error envelope
gains no fields.

Transitions alone write audit op `set_providers` with target
`providers:<credential-id>|<sorted-comma-list>`, with no spaces; clearing leaves the
trailing `|`. Parse this provider target by splitting on the **last** `|`, since provider
ids cannot contain it. An unchanged set writes no audit entry and does not move `view`.

### Operator-asserted `plan_tier` (migration 16)

A credential can hold an operator override in migration 16's plaintext
`credential_plan_tiers` table. Pricing owns its vocabulary; arbitrary valid identifiers,
including future pricing plans, remain allowed. The vault also seals `detected_plan`
beside identity: the mapped tier (possibly absent), raw provider value as text (possibly
absent), and observation time in Unix milliseconds. No migration or record schema bump is needed:
records are JSON, and the decoder in `4ddc294` ignores unknown fields. Rollback reads them
but discards detection metadata when it rewrites a record.

Detection uses exact known values only:

- ChatGPT (`openai` adapter): access-token JWT claim
  `https://api.openai.com/auth.chatgpt_plan_type`: `free` → `free`, `go` → `go`,
  `plus` → `plus`, `prolite` → `pro_100`, `pro` → `pro_200`, `promax` → `pro_500`,
  `edu` and `education` → `edu`, and `enterprise`, `hc`, `ent26`, `hc_consumption`, `law`,
  `finserv`, `enterprise_cbp_automation`, `enterprise_cbp_usage_based` → `enterprise`.
  `team`, `business` and the other values OpenAI uses are unknown strings here, because
  nothing shows which seat they are. Read every newly minted token at login and refresh;
  no HTTP call.
- xAI (`xai` adapter): the number in the access-token JWT claim `tier`: `0` → `free`,
  `1` → `supergrok`, `3` → `x_premium`, `4` → `x_premium_plus`, `5` → `supergrok_heavy`,
  `6` → `supergrok_lite`, `7` → `supergrok_plus`. Any other number yields no tier and is
  kept as the raw value. A claim that is not a number counts as missing. Read at login and
  refresh, as for ChatGPT; no HTTP call. A login token without the number adds no
  observation, so on a repeated login to the same account the earlier one stays until the
  next refresh.
- Claude (`anthropic` adapter): bearer `GET https://api.anthropic.com/api/oauth/profile`.
  `organization.organization_type` is checked first: `claude_enterprise` → `enterprise`,
  and `claude_team` yields no tier whatever its rate limit is. For both, that field is the
  raw value. Otherwise `organization.rate_limit_tier`: `default_claude_max_20x` → `max_20x`,
  `default_claude_max_5x` → `max_5x`, `default_claude_pro` → `pro`. When that field is
  absent, `organization.organization_type` equal to `claude_pro` maps to `pro`.
  `claude_max` alone cannot distinguish the Max prices. These fields are grounded in
  public Claude Code examples, not an independently captured live profile.

Unknown provider values, empty or missing claims yield no tier, never a guessed plan.
A successful unknown observation clears the old detected tier. Network, non-200
and malformed profile responses keep the old observation.

Claude login bounds its profile request at five seconds before deposit; failure produces a
note and still deposits tokens. For refreshing Claude logins, refresh commits tokens
immediately, then starts a five-second-bounded profile request in the background. Its
result is held in a durable table, bound to the credential's version, access-token hash,
and identity, and folded into the **next** refresh commit. Holding it does not rewrite or
bump the version of the just-served token. A saved observation survives a restart; a best-effort persistence failure
only loses that observation. Applying it, replacing or removing the credential, or
finding a mismatched binding discards the held row.

Long-lived Claude logins do not refresh. The daemon checks the bearer profile for active
local long-lived logins five minutes after startup and then every 24 hours, with the same
timeout and plan mapping. A changed tier or raw plan value replaces the sealed detection,
increments `record_version`, updates the end-date row and appends one `detected_plan`
audit entry with actor `vault` targeting the credential id, all in one transaction. Token
bytes are unchanged. If neither plan nor identity changes, the read does not write.

After startup the daemon visits active local Claude logins missing any part of the combined
identity. It reads profiles one at a time with the same five-second timeout, using the
normal refresh path first if a refreshing login's token is expiring. Existing profile reads
on refresh and on long-lived logins also observe these UUIDs. A profile cannot replace the
person in an existing identity. A mismatch or failed profile read leaves identity unchanged
and does not mark the login as needing re-authentication. The startup and long-lived profile
writes require the same active record version and incarnation and the writer lease. An
automatic identity change adds a `set_identity` audit entry with actor `vault` in the same
transaction as the stamp, including when a held observation rides a token refresh.

For refreshing logins, staleness follows token renewal: ChatGPT access tokens live about
**10 days**, so a plan change may take that long to appear. Refreshing Claude access
tokens live about **8 hours**; profile work
runs each renewal (roughly three requests per account per day), but folding the result
into the following renewal can add another interval (about **16 hours** after a change
in normal use). Idle accounts or repeated profile failures have no fixed wall-clock bound.
Operator overrides always win until cleared and can remain stale indefinitely.

`credential.list_scoped` emits the effective `plan_tier`: operator override first,
otherwise the detected tier. `plan_tier_source` is `operator` or `detected`, omitted when
there is no tier. Both fields require `read` or `list` authority and follow **identity**,
not `provider_ids`: sign/open-only rows omit both. Absent values are omitted, never null
or empty. Operator edits do not bump `record_version`. Detection rides token writes for
refreshing logins; a changed detection on a long-lived Claude login bumps the version.
The scoped `view` frames the optional tier then optional source after `auth_method`,
followed by the service, incarnation and current-value observation time above.
Both omitted values contribute absence bytes; switching source changes the view even
when the effective tier stays equal. Deployment changes nonempty views once; empty
inventory views remain unchanged.

Replacement deposits (`put --replace`, compare-and-swap replace, native re-login,
import/picker replacement, and cookie replacement) compare the stored and
resulting normalized `account_id`; `set-identity` also compares those identities. A different account clears the old override and
old detected observation; a fresh observation from the incoming login can be retained.
The override clear is audited in the same transaction as replacement. Equal account ids, including two
absent ids, keep it; a retained identity is compared after preservation. If the previous
envelope cannot be decoded, repair clears any tier because account equality cannot be
established. Token refresh alone does not change account identity or touch the assertion;
a profile observation that moves a Claude login to a different known organization clears
the previous account's override.
Removing a credential removes its tier, even without foreign-key enforcement.

`crates/credentials-module/tests/vectors/list-scoped-v2.json` pins real dispatched
list replies for search and Kimi coding keys, a learned organization id, present
and absent `hosts`, lifecycle states and category-filtered visibility, plus the
real watch opening, category-change
and revoked-caller terminal frames. Its unknown-method case is the dispatcher's actual reply to an unsupported
method, standing in for an older vault. Storage incarnations and detection times are
fixed test values; only the process-local watch boot nonce is normalized to zero.
`crates/credentials-module/tests/vectors/get-scoped-v1.json` pins real dispatched
`get_scoped` replies for a catalog row with invalid-key evidence, a catalog row with
`invalid_key: null`, and an OAuth record with `hosts` alone.
`crates/credentials-module/tests/vectors/list-scoped-claude-combined-account-v1.json` is a `credential.list_scoped` Response body for one Claude subscription login (`oauth:anthropic:example`) whose stored identity carries the combined `account_id` `11111111-2222-4333-8444-555555555555:66666666-7777-4888-9999-000000000000`, `email` `combined@example.invalid`, `org_name` `Combined Example Org` and `refresh_adapter` `anthropic`, listed by a caller holding a `list` grant.
`list-scoped-claude-org-identity-v1.json` and `get-scoped-claude-org-identity-v1.json`
in the same directory record the list and get response bodies for that synthetic login
with `person_id` and `org_id` present.
Prefer `list-scoped-claude-org-identity-v2.json` and `get-scoped-claude-org-identity-v2.json`
for reader checks: they use `list` and `read` grants on `anthropic-native` and a fixed,
far-future access-token expiry so replays using the wall clock see a fresh token.
Each case in the bundled suites carries decoded JSON, base64url reply bytes and a reply
hash. `SHA256SUMS` pins both the bundles and the standalone response bodies. With
`CK_EMIT_LIST_SCOPED_VECTORS=1`, run
`list_scoped_v2_vectors_are_emitted_by_real_handlers_and_pinned` for the original set or
`claude_org_identity_v2_vectors_are_emitted_by_real_handlers_and_pinned` for the reader samples.

### `admin.set_plan`

Gate 2, the operator master-key transcript HMAC, authorizes this v2 admin operation.
Trusted Desktop can also submit it through `operator.op`.
Modules and enrolled consumers cannot write tiers. Set and clear request bodies:

```json
{"op":"admin.set_plan","v":2,"credential_id":"oauth:anthropic","plan_tier":"max_20x"}
{"op":"admin.set_plan","v":2,"credential_id":"oauth:anthropic","plan_tier":"max_20x","since_ms":1735689600000}
{"op":"admin.set_plan","v":2,"credential_id":"oauth:anthropic","plan_tier":null}
```

Success returns `{"plan_tier":"max_20x"}` or `{"plan_tier":null}`, also for an unchanged
assertion. Clearing removes **only the operator override**; a detected tier becomes
effective again. A tier must match `[a-z][a-z0-9_]{0,31}`: lowercase ASCII, 1–32 characters,
starting with a letter. Syntax is checked before credential lookup. Bad syntax refuses
with permanent `invalid_plan_tier`; an unknown credential refuses with `credential not
found`, including a clear. Refusals change neither metadata nor audit.

For a synced name, send the reviewed `items` set when setting or clearing the
plan. See [Changing a synced name](#changing-a-synced-name) for the set and
the missing- and stale-set refusals. An unsynced name does not require `items`.

Optional `since_ms` applies only to a tier set in the same operation. It must be a
positive integer no greater than 9007199254740991 (the exact JSON-integer bound)
and no later than the vault's current time. Wrong types, zero, negative, fractional,
out-of-bound or future values, or supplying it without a tier, refuse with the same
permanent `invalid_plan_tier` code. Setting a tier without `since_ms` stores NULL,
never inheriting a previous date. Clearing removes both the override and its date.
Repeating the same tier and date is a no-op; changing only the date is a real edit
with one audit row, updating the row in place and preserving its observation time.
A real tier change resets the observation time to now. The `--since` flag of `ck auth set-plan` accepts a UTC `YYYY-MM-DD` date
(midnight UTC), an RFC 3339 timestamp, or epoch milliseconds. `ck auth list` shows
the supplied date beside the operator tier; JSON lists use `plan_tier_since_ms` or null.

Only actual tier/date transitions write an HMAC audit row with op `set_plan` and target
`plan:<credential-id>|<old-tier>|<new-tier>`. An absent old or new tier is the empty field;
parse by splitting off the **last two** `|` delimiters. Automatic account-change clears
remove the date with the override. A date-only edit retains the same old/new tier
in this target; the audit format does not embed timestamps. Automatic clears
use the actor that replaced the credential and the same audit format. A manual tier edit does not
rewrite the local credential envelope or change provider ids or authorization
categories. Sync reads the record to publish the edited item.

### `admin.set_charge_basis`

This v2 or v3 operation is available through the signed `admin.op` and to a trusted
desktop through `operator.op`. The offline CLI uses the same apply under the
single-writer lease. Send `charge_basis` explicitly, including `null` to clear:

```json
{"op":"admin.set_charge_basis","v":2,"credential_id":"apikey:openai:work","charge_basis":"metered_api"}
{"op":"admin.set_charge_basis","v":3,"credential_id":"apikey:openai:work","charge_basis":"metered_api","allowance":{"amount":"5.00","unit":"usd"}}
{"op":"admin.set_charge_basis","v":2,"credential_id":"apikey:openai:work","incarnation":"<incarnation from connectors.list>","charge_basis":null}
```

`incarnation` is an optional string. Desktop sends the incarnation of the
`connectors.list` row it showed, so a deletion or replacement before the write
cannot apply the override to a different key. With no incarnation (as in the
CLI), the operation addresses the row by id alone.

Both versions require the reviewed `items` set on a synced name, including for
clears and allowance-only changes. See [Changing a synced name](#changing-a-synced-name).

V3 accepts `allowance` only with `metered_api`. The setting replaces the previous
one: v2 and v3 requests without `allowance` clear any old allowance. A v3 allowance
has two string members. `amount` is a positive decimal of at most 20 characters,
with no sign, exponent or leading zeros. `usd` allows one or two fractional
digits, including amounts such as `0.50`; all other units require whole numbers.
`unit` matches `^[a-z][a-z0-9_]{0,31}$`. The vault does not check the unit against
the provider's catalog entry.

Success returns `{"charge_basis":<value or null>}` and, on v3 only when set,
`"allowance":{"amount":<string>,"unit":<string>}`. Only `metered_api` and
`subscription_included` may be set. A malformed body refuses at decode
(`invalid_params` on `operator.op`). An invalid or disallowed `allowance`
(including explicit `null`) refuses with a permanent `invalid_params` naming
`allowance`. A missing row or mismatched incarnation
gives `not_found`; a row other than a saved API key or gateway gives
`charge_basis_override_not_allowed`.
Both domain refusals are permanent. On the signed carrier they are the
`code/class` message of an `admin_refused` error. No refusal changes the override.

Setting `subscription_included` lets apps skip spend checks. Adding an allowance,
raising its amount, or changing its unit also widens what counts as free usage.
At Careful or Locked, both online carriers wait for `operator.confirm`, naming
the credential and the proposed basis or monthly allowance. Lowering the same
unit or clearing the allowance does not prompt. Deleting or re-creating the
credential drops the old incarnation's override and allowance in the same
transaction. Only actual changes write an HMAC audit row with op
`set_charge_basis` and target `charge_basis:<credential-id>|<old>|<new>`; an
absent old or new value is an empty field. A metered setting with an allowance
uses `metered_api:<amount>:<unit>` within that old or new field. Split from the
last two `|` delimiters.

Handler-recorded examples are in
`crates/credentials-module/tests/fixtures/charge-basis-v1.1/` (v2) and
`crates/credentials-module/tests/fixtures/charge-allowance-v1/` (v3).

### `admin.set_this_computer_only`

This operation is available on signed `admin.op` and in the offline CLI under
the single-writer lease. It is not available on trusted-desktop `operator.op`.

```json
{"op":"admin.set_this_computer_only","v":1,"credential_id":"opaque:example","this_computer_only":true}
{"op":"admin.set_this_computer_only","v":2,"credential_id":"apikey:example","this_computer_only":true,"items":[{"item_id":"00112233445566778899aabbccddeeff","version":1}]}
```

The result is `{ "this_computer_only": true }` (or `false` when cleared).
`incarnation` can be supplied to bind the change to the row the caller reviewed.
A missing credential or an incarnation mismatch returns `not_found/permanent`.
Only otherwise syncable local API keys (including gateway keys), cookies, DSNs,
opaque records and token keys can carry the mark. Signing keys, KEM keys, OAuth
and other non-syncable records return `this_computer_only_not_applicable/permanent`.

Setting the existing value does nothing and writes no audit row. A change writes
one HMAC audit row with op `set_this_computer_only` and target
`this_computer_only:<credential-id>|<old 0/1>|<new 0/1>`. Clearing a set mark allows
the key to sync to every computer and requires `operator.confirm` at Careful or
Locked. Clearing behaves the same in v1 and v2; `items` is accepted only when v2
sets the mark, and is otherwise `invalid_params/permanent`. A paired phone or desktop app
makes the same change with `manage.set_this_computer_only`, whose counterpart is v2 (see
[Phone changes](#phone-changes-manage)).

#### v1: mark a key that has not synced

v1 does not unpublish a key. For a name with an owned sync item, setting the
mark refuses `this_computer_only_synced/permanent` if this vault has a recorded
publication or an outstanding send reservation. A reservation left after a
failed send or a restart could mean the hub received the list but its reply was
lost. If no publication is recorded but a send is active in this process,
`this_computer_only_busy/transient` means to try again shortly. Otherwise the
mark removes the unsent owned item in the same transaction, with no replace or
delete note. An existing key can be marked only while this vault has never sent
its list of synced items to the shared hub, the store every computer's vault
reads synced items from. If the local row is backed only by another computer,
marking keeps the current value, discards the retained peer items for the name,
and sends no replace or delete note. This does not change the owning computer's
key or its sync with any other computer. Setting the mark with v1 never prompts.
These rules also apply when setting the mark with `admin.store` v2.

#### v2: keep a synced key on this computer only

v2 setting the mark works on any saved key at any time. It never returns
`this_computer_only_synced` or `this_computer_only_busy`. In one transaction it
keeps the row, its value, incarnation, record version, grants and handles, sets
the mark with the audit row above, and does the sync bookkeeping of a synced
delete for the name: this vault's owned items for the name are retired, live
peer items get delete notes, and the name's backing, held rows and retained peer
items are discarded. Every other computer then deletes its copy as it does for
a synced delete. On a computer that holds only a received copy, the copy stays
here and the owner's item gets a delete note, so the owner deletes its original.
A name with no sync state is only marked, with no notes.
With `secrets_sync` off the setting works the same and replies the same: the key
stays here, and the retirements and delete notes wait on this vault until
`secrets_sync` is turned back on, when the other computers delete their copies.

When the name has live sync items, the request carries `items`, the reviewed set
from the row's `sync.items`, checked as for `admin.remove`. The refusals are
those of the [reviewed sync set table](#changing-a-synced-name):
a set that no longer matches is `not_found/permanent`, a request without `items`
is `statement_outdated/permanent`. Nothing changes on a refusal. A name with
no live sync items needs no `items`.

Different live values do not refuse the mark. This computer keeps the value it
serves and retires only its own item; it sends no note about the others' items, so
the other computers keep their values and no longer have a conflict because of this
one. The confirmation then says
`Stop syncing <credential-id>; all other computers keep their own values`.
One case still refuses with `sync_conflict_unresolved/permanent`: this vault also
owns another value of the name, taken over from a removed computer. Leaving sync
would delete that value everywhere, so the person chooses first.

Setting the mark on a name with live sync
items deletes copies on other computers, so at Careful and Locked it requires
`operator.confirm` with the summary
`Stop syncing <credential-id> and delete it from all other computers`.
If the name gains live items between the confirmation and the write, the write
refuses `approval_stale` and changes nothing. A name with no live sync items
never prompts. The offline CLI cannot confirm, so at Careful and Locked it
refuses a v2 mark on a name with live items like other confirmed changes.

Signed `admin.op` admits these versions for the setter and the atomic writes used
by `ck auth put`:

| `op` | `v` | Params |
|---|---|---|
| `admin.set_this_computer_only` | 1, 2 | `credential_id`, `this_computer_only` (boolean), `incarnation?`; v2 adds `items?` |
| `admin.store` | 1, 2, 3 | `id`, `record`, `audit_op`, `mode`, `items?`; v2 adds `this_computer_only?`; v3 lets a marked replacement take `items` |
| `admin.store_with_categories` | 1, 2 | `id`, `record`, `categories`; v2 adds `this_computer_only?` |
| `admin.store_with_media_choice` | 2, 3 | `id`, `record`, `audit_op`, `mode`, `media`, `items?`; v3 adds `this_computer_only?` |
| `admin.gateway_create` | 2, 3 | `id`, `record`, `audit_op`, `base_url`, `auth_header`, `auth_scheme`, `headers`, `provider_ids`; v3 adds `this_computer_only?` |

On a write, `this_computer_only: true` sets the mark in the same transaction as
the key; an omitted or false value does not change an existing mark. In
`admin.store` v2 and the other bodies, a marked replacement does not take
`items`: it edits this computer's row only and uses the v1 refusal and
peer-detachment rules. An `admin.store` v3 replacement with
`this_computer_only: true` follows the v2 setter: it takes the reviewed `items`,
keeps the new value here, deletes the name from the other computers, and needs
the same confirmation. `ck auth put` sends a newer body version only when
`--this-computer-only` is set, and v3 only for a replacement. Never retry a
refused new version without the mark. Replacing a credential keeps its mark;
removing the row removes the mark. `ck auth list` displays the mark and `--json`
includes `this_computer_only: true` only on marked rows. On app-facing listings,
saved keys show the mark on `connectors.list` (local rows) and agent secrets on
`secret.list` (`secrets[]` rows), as `this_computer_only: true` on a marked row
only; the member is absent otherwise, never `false` or `null`.

#### `admin.secret_set_this_computer_only` and `admin.secret_put` v3: agent secrets

Agent secrets (sync domain `secret`) take the same mark.

```json
{"op":"admin.secret_set_this_computer_only","v":1,"name":"ops-key","this_computer_only":true,"items":[{"item_id":"00112233445566778899aabbccddeeff","version":1}]}
```

| `op` | `v` | Params |
|---|---|---|
| `admin.secret_set_this_computer_only` | 1 | `name`, `this_computer_only` (boolean), `incarnation?`, `items?` |
| `admin.secret_put` | 2, 3 | as before; v3 adds `this_computer_only?` |

The result is `{ "this_computer_only": true }` (or `false` when cleared). The
setter has exactly the semantics of `admin.set_this_computer_only` v2 above.
Setting the mark keeps the secret's row, incarnation, sealed value, grants and
pending requests here, and does the sync bookkeeping of a synced delete for the
name, so every other computer deletes its copy together with its grants and
pending requests there, as it does for a synced `admin.secret_delete`. On a
computer that holds only a received copy, the copy stays here and the owner
deletes its original. A name with live sync items needs the reviewed `items`,
with the same refusals: a set that no longer matches is `not_found/permanent`,
a missing set is `statement_outdated/permanent`, and different live values are
handled as for a key. At Careful and Locked a name with live
items requires `operator.confirm` with the summary
`Stop syncing secret <name> and delete it from all other computers`.
A secret that never synced is only marked, with no notes and no prompt.
Clearing the mark requires the same confirmation as clearing a key's mark and
then publishes the secret again. `items` is accepted only when setting the mark;
otherwise it is `invalid_params/permanent`. A missing name, or an
`incarnation` that does not match, is `not_found/permanent`. A corrupt secret
cannot be compared with other copies and refuses
`this_computer_only_not_applicable/permanent`. So does a secret for a local program that
[belongs to another computer](#secrets-for-local-programs): it would be kept only where nothing
can use it. That refusal says where to set the mark, on `operator.op` in `message`: `This
secret works only on <computer>. Set "this computer only" there.` Setting the current
value does nothing and writes no audit row. A change writes one audit row with op
`set_this_computer_only` and target
`this_computer_only:secret:<name>|<old 0/1>|<new 0/1>`.

`admin.secret_put` stays create-only, so v3 only marks a create: with
`this_computer_only: true` the secret is written and marked in the same
transaction and is never published. While the vault doesn't know the machine id of its
computer, a local-program secret with the mark refuses
`this_computer_only_not_applicable/permanent`. `ck auth secret put` sends v3
only with `--this-computer-only`; `ck auth secret this-computer-only --name
<name> [--off]` sends the setter and reads the reviewed set itself. A paired phone's
counterpart is `manage.secret_set_this_computer_only` (see
[Phone changes](#phone-changes-manage)). `ck auth
secret list` ends a marked secret's line with `(this computer only)`. The
trusted desktop's `operator.op` offers the setter and `admin.secret_put` v3; see
[§ 20](#20-operatorop--desktop-vault-operations).

### `admin.operator_sign` and `ck auth sign`

This operator-only signing path uses the existing admin Gate 1 (direct bind) and
Gate 2 (master-key transcript HMAC), not a capability handle, grant, or enrollment
token. The offline CLI uses the same applier under the single-writer lease.

```json
{"op":"admin.operator_sign","v":1,"id":"signing:account-machine:1","payload_b64":"Y2hhbGxlbmdl"}
```

Only `SigningKey` records with sealed `operator_sign: true` are eligible. Unknown
ids, other kinds, and unflagged keys all refuse with `key is not marked for
operator signing`, before payload validation. Payloads use standard padded base64
and a 64 KiB decoded limit (`MAX_OPERATOR_SIGN_PAYLOAD`), enforced in the shared
admin applier online and offline. The admin envelope limits are unchanged; bus
`credential.sign` retains its separate 1 MiB limit. After validation, the vault commits
a `sign` audit row containing only the payload's plain SHA-256 (never payload bytes), with
actor `route-admin` online or `offline-cli` offline. The append checks the key's
record version inside its transaction. Audit failure returns an error and no
signature; signing happens only after the append succeeds, regardless of the
record's separate `audit_each_signature` value. Signed bytes are published with the
signature; keeping the row's digest plain preserves external payload verification.

The `admin.operator_sign` result has exactly three string fields plus an integer:
`key_id` (the first eight bytes of SHA-256 of the public key, lowercase hex),
`public_key_hex` (64 lowercase hex characters), `signature_hex` (128 lowercase
hex characters, detached Ed25519), and `audit_seq` (the `seq` of the `sign` audit
row committed with the signature). The JSON object is emitted in sorted key
order: `audit_seq`, `key_id`, `public_key_hex`, then `signature_hex`.

`ck auth mint-signing-key --id signing:account-machine:1 --operator-sign` seals
both `operator_sign = true` and `audit_each_signature = true`. Both flags are
additive schema-1 metadata, omitted when false; older records default to false.
Older decoders can read flagged records but drop `operator_sign` on rewrite,
revoking operator permission. Replacement keys require the flags again.

`ck auth sign --id signing:account-machine:1 --payload-file <path>` signs the exact
file bytes (`-` reads stdin). By default, success prints exactly one JSON line
with only `key_id`, `public_key_hex`, and `signature_hex`, in that order. This is
the machine-readable interface for operator-terminal account authentication.
Pass `--audit-seq` to include `audit_seq` as the first field so a script can
identify the row in `ck auth audit` and compare its payload hash. The audit row
is written either way. Refusal exits 1 with a diagnostic on stderr and no
signature on stdout. Don't enable `operator_sign` on a key whose signatures
require a separate approval, such as the root keys `signing:cortexkit-root:1` and
`signing:gh-manifest-root:1`, because this path would sign without that approval.
Bus `credential.sign` authorization and unflagged key behavior are unchanged.

### `admin.signing_public_key` and `ck auth public-key`

This read uses the existing authenticated admin plane when a daemon is running.
It does not authorize a consumer principal, capability handle, or grant.

```json
{"op":"admin.signing_public_key","v":2,"id":"signing:account-machine:1"}
```

The result contains only `public_key_hex` (64 lowercase hex characters) and
`key_id` (the first eight bytes of SHA-256 of the decoded public key, lowercase
hex). The record must be a local `SigningKey`, regardless of its `operator_sign`
flag. An absent id returns `signing_key_not_found/permanent`; another record kind,
including `KemKey`, returns `not_signing_key/permanent`. Quarantined, unreadable,
or malformed records use the existing store-error reply. A daemon without this
operation refuses the unknown discriminator; the CLI does not fall back on that
refusal.

`ck auth public-key --id <id>` prints `public_key_hex <hex>` and `key_id <hex>`,
in that order, like the last two lines of `ck auth mint-signing-key`. Offline it
opens the store read-only without taking the writer lease. Neither path writes
an audit row, modifies a record, or returns any private key material.

### Category and grant audit targets

`admin.store_with_categories` is a create-only operator write. Its original body has `v: 1`,
`id`, `record`, and `categories` (a nonempty list of category names). V2 adds the
optional [local mark](#adminset_this_computer_only). The explicit
set replaces catalog defaults. The write stores the record and categories and
appends `put` followed by `set_category` in one transaction. A refusal leaves all
of them unchanged. The legacy `admin.store` body is unchanged; clients must not
fall back to it when a daemon does not recognize `admin.store_with_categories`.

Category transitions use audit op `set_category` and target
`category:<credential-id>|<sorted-comma-list>`; clearing the set leaves the trailing `|`.
Migration 10's one category backfill row uses audit op `category.migrate`, actor
`migration:10`, and target `category:forge-identity|<sorted-comma-list-of-credential-ids>`.
New grant targets use
`grant:<operation>:<principal-kind>:<principal-id>:<selector-kind>|<stored-selector>`.
The category and grant formats parse by splitting on the first `|`. Historical grant targets without `|`
remain valid audit-chain strings and are never rewritten.

### `admin.store_with_media_choice`

On the authenticated `admin.op` route, `admin.store_with_media_choice` carries
an explicit `media` boolean for a create that resolves the provider's default
groups. The original body version is `v: 2`; `v: 3` adds the optional
[local mark](#adminset_this_computer_only). Other versions are refused as
unsupported admin-op schema versions. Only `mode: {"kind":"create"}` is valid;
replacement modes are refused as `invalid_params`. A vault that does not know
the discriminator refuses it; do not retry as `admin.store`, which cannot carry
the choice.

Example serialized `op_body` (synthetic key bytes):

```json
{"op":"admin.store_with_media_choice","v":2,"id":"apikey:openai:sample","record":{"schema_version":1,"kind":"api_key","source":"operator","record_version":1,"expires_at_ms":null,"refresh_adapter":null,"oauth":null,"payload":[115,97,109,112,108,101]},"audit_op":"put","mode":{"kind":"create"},"media":false}
```

Successful `Response` body at `media_keys_for_new_keys: "ask"`:

```json
{"result":{"stored":true,"media_dropped":true}}
```

At commit, `"ask"` keeps `media-provider` only for `media: true`; plain
`admin.store` does not supply a choice. `"automatic"` keeps the defaults
regardless of the choice. Other groups are unchanged. The result of either
admin create includes `media_dropped: true` only when the rule actually
removed the group. It is omitted otherwise. Explicit groups, replacements and
gateways do not use this rule.

### `admin.approval_preview`

On the same authenticated route, this operation plans the nested `body`
without applying it or asking for confirmation. Its version is exactly
`v: 2`; the vault also validates the nested operation's own version and
parameters. Nesting another preview is refused as `invalid_params`.

Example serialized `op_body`:

```json
{"op":"admin.approval_preview","v":2,"body":{"op":"admin.secret_multi_host_set","v":2,"enabled":true}}
```

Successful `Response` body when `terminal_widening` is `"approve"` and the
switch is off:

```json
{"result":{"confirm":true,"summary":"Turn on multi-host secrets"}}
```

`confirm` is true when the preview predicts a computer check; `summary` is
omitted when `confirm` is false. A replace preview can include the count of live
pinned automations. It does not have the new key bytes to tell whether the
pin will actually change. The answer is advisory: the real operation is
checked again against the effects it would add at commit. A refused preview
does not bypass that check. Before sending a preview, `ck auth` uses `[]` for
a record's byte `payload` and `""` for OAuth token and client-secret strings,
gateway header values, secret `material_b64url`, and GitHub App completion
`code`. It retains the metadata needed to plan the operation.

---

## 4. `credential.status` — the cursor surface

`status` answers without minting anything. It is the surface to poll for a local record.
For a remote record it reports B's stored observation only: poll `get_scoped` to observe a
repair at the home (§14).

A store failure while resolving a handle or reading its metadata reports the same
transient `last_error_code` as the other handle reads (`refresh_failed` for an
underlying store outage), never `not_found`. No keys are added to that handle status
reply; the error code's class determines retry policy.

A scoped grant lookup failure returns a classified refusal rather than a status body,
whether the requested id is local, remote, or unresolved:

```json
{"result":{"error":{"class":"transient","code":"store_error"}}}
```

When the lookup succeeds, unknown and uncovered ids still get the same unresolved
status body (`ready: false`, `last_error_code: "not_found"`, no id or version).

| field | meaning |
|---|---|
| `ready` | the vault will attempt to serve this record |
| `credential_id` | resolved operator-chosen label, for verifying an existing binding only |
| `record_version` | monotone change cursor over the stored MATERIAL |
| `stale_pending` | whether a report marked the token stale, so the next `get` pays an upstream exchange (held back while the version is inside the report cooldown, §5) |
| `last_error_code` | the most recent refusal, if any |

`credential_id` is absent for overall readiness and unresolved addresses; verify a held
binding with it, but never route on it—account routing remains `account_id` +
the refresh adapter, never `record_version`. Use `record_version` to invalidate
cached material, not to identify an account pool.

**An unresolved handle is an answer, not an error.** A handle that is unknown or revoked
returns a normal result, `{"ready":false,"last_error_code":"not_found","lease_held":…}`,
with `credential_id`, `record_version` and `stale_pending` all ABSENT (never null, never a
sentinel): an id would tell a probe what exists, a placeholder version would compare as
older than every real one so a poller would chase a change that never comes, and a
defaulted `stale_pending` would assert something about a record the vault never looked
at. Decode each of the three as optional. `@cortexkit/claustrum-client` does so from
0.5.0: `recordVersion` and `credentialId` are optional on `CredentialStatus` and are
omitted from the object when the reply omits them; 0.4.x threw `invalid_status` on this
shape.

The Rust client's `CredentialStatus` retains optional `record_version` and
`last_error_code`; an absent `stale_pending` decodes as `false`. It does not expose
`credential_id` or `lease_held`. Its producer-fixture tests cover both status replies.

The exact reply bytes for a resolved and an unresolved handle, and for `credential.get`
with every optional field present and with every one absent, are pinned in
`crates/credentials-module/tests/fixtures/enrollment_wire_contract.json` by
`handle_read_wire_fixture_pins_get_and_status_replies`, which produces the status rows
from the real status surface. On `get`, `expires_at_ms` is the one optional field sent as
an explicit `null` rather than omitted.

**`record_version` and `ready` move independently, and that is deliberate.**
`record_version` tracks material: it bumps on refresh and on replace. `ready` tracks the
state verdict. So `ck auth reactivate` — the repair for a credential wrongly marked dead
— moves `ready` false→true **without** bumping `record_version`, because no material
changed. A consumer polling only the version cursor will hold a repaired credential dead
indefinitely. **For local records, poll `status`; use `record_version` as the material
cursor and `ready` as the serving verdict.**

**`status` is a cursor, `get` is the authority.** They can legitimately disagree:
`ready` is computed from stored state without decrypting, while `get` also gates on the
sealed record kind. A `SigningKey` reports `ready: true` and refuses `get` with
`kind_not_gettable` — both answers are correct and the codes explain the divergence at
the point of failure.

---

## 5. Reporting a failure you observed

`credential.report_auth_failure { handle, provider_status, record_version, reporter_source? }`

**Token keys.** A report never changes a token key's state. A current-version 401
drops every kept token, so the next read makes a new one. A 403 and a stale
`record_version` change nothing. Each report leaves a `consumer_report_stale` row in
`ck auth events`. All tokens of one key share a `record_version`, and a wrong clock
also gives a 401, so a report can't show that the key itself is dead. If fresh tokens
keep failing, check the computer's clock first, then replace the key.

`ck auth reactivate` and `manage.reactivate` put a token key back into service from
`needs_reauth`, `retired` or `corrupt`, as long as its stored fields still open.
`record_version` stays the same. If the fields don't open, `state_changed` is `false`
and the key must be replaced.

**Report only when you believe the credential itself is invalid** — not because an
endpoint refused a request for resource permissions, rate limits, or a missing repo
selection. A 403 for "this app cannot see that repository" is not a dead credential, and
reporting it as one can take a working credential out of service. The remaining
rules in this section describe reports on other credential kinds.

`record_version` is a compare-and-swap fence: a report naming a superseded version is a
state no-op (it still records a diagnostic row, so the report is never invisible). This
is what stops a slow client's stale 401 from invalidating a credential that has since
refreshed.

The effect is **stale-marking, not killing**: a refreshable credential is marked stale so
the next `get` refreshes it, and only a subsequent `invalid_grant` from the provider
latches `needs_reauth`. A non-refreshable credential latches immediately, since there is
no recovery path to attempt.

**A report does not buy a refresh inside the 60 s cooldown.** The report is applied as
above: the token is marked stale, and once the cooldown has passed the next `get`
refreshes it without another report. But a credential whose current `record_version` was
written less than 60 s ago (`REPORT_REFRESH_COOLDOWN_MS`; a refresh writes a new version)
keeps serving its current token until the window passes, with no upstream call. The
cooldown exists because OpenAI, Anthropic and antigravity rotate the refresh token on every
exchange and revoke the whole token family on reuse, so a burst of report-driven refreshes
puts the login itself at risk. An expiring token, or one that cannot meet your
`min_ttl_ms`, still refreshes inside the window.

So the protocol after a report is: re-read, and if `record_version` did not change, pause
before using the credential again. Do not report the same version in a loop. Repeated
reports change nothing inside the window and each one is a diagnostic row; the vault records
the held-back refresh once per version as `auth_events.kind = stale_refresh_deferred`.

`reporter_source` is a closed vocabulary — `direct`, `relay_status_field`,
`relay_message_parse` — recorded for forensics. An unrecognised value is stored as
`unrecognised` rather than persisted verbatim.

### If you gate reports on a provider's error body, gate on the WRONG-REQUEST case

The rule above asks you to report only a credential you believe invalid, and a provider
that answers every case with a bare `401` does not let you tell. Some providers do carry a
discriminating field in the error body, and the direction you gate it in decides which way
the gate fails.

Gate on **"this value means the request was wrong"** and suppress those. Do not gate on
"this value means the token was dead" and report only those — an unrecognised or newly
added value would then suppress a real dead-token report, the vault never learns, and the
credential stays unusable until something else discovers it.

Inverted, an unrecognised value still reports. The version fence absorbs the cost of a
wrong report; nothing absorbs the cost of a suppressed one.

And do not adopt a discriminator you have only observed in one of the two cases. Seeing
`authentication_error` on a dead token does not establish that it is absent when the
request shape is wrong, and a gate built on that half-observation fails open in exactly
the direction above. Over-reporting behind the fence is the correct default until both
cases have been seen side by side.

### A status outside {401, 403} is REFUSED, not ignored

The vault acts only on `401` and `403`. A report carrying any other status, such as
`429`, `402` or a `5xx`, refuses with `report_status_not_credential_death` (`permanent`),
so a consumer that misclassifies quota or server refusals as credential deaths learns so
on its first report instead of receiving a success that changed nothing.

Refusing costs you nothing you can observe: you already hold the credential, and the
report is advisory. That is why this is a refusal where a refused *fetch* would be an
outage.

**`403` is still honoured, and deliberately.** It is genuinely ambiguous across
providers — GitHub uses it for permission refusals on a perfectly live token, and xAI has
used it for a real credential death. This surface sees only the number. Refusing
`403` would fail toward a dead credential that looks healthy, which is the worse
direction, so the judgement stays with you: report only when you believe the credential
itself is invalid.

An out-of-vocabulary status is refused rather than rate-limited because a throttle would
turn a loud classification defect into a quiet one.

---

## 5a. Reporting a quota reading (`usage.report_scoped`)

Plugins can relay quota readings without being attested modules. Parameters are
`{credential_id, reading, enrollment_token?}`. The optional enrollment token resolves
the same way as on `credential.get_scoped`; otherwise the route's reserved principal
is used. The caller must hold an exact or category `read` grant for the credential.
Unknown ids, ungranted callers and revoked enrollments/grants return the byte-identical
`not_found`/`permanent` reply used by `credential.get_scoped`.

`reading` must be a JSON object whose compact serialization is at most **15,360 bytes**.
Top-level `credentialId` and `vouched` keys are forbidden, even if null. Invalid shapes,
reserved keys and oversized readings produce a transport `invalid_params` Error frame,
not a credential verdict. Provider-specific fields are opaque to the vault.

The response means only that the reading was queued in memory, never that insula
accepted it. No audit-chain row is written. First use is recorded once per credential
and principal in `auth_events`, as on the other scoped read operations.

Golden request (a reserved reader can omit `enrollment_token`):

<!-- golden:usage.report_scoped.request -->
```json
{"method":"usage.report_scoped","params":{"credential_id":"oauth:claude:synthetic","reading":{"observedAtMs":1793600000000,"provider":"claude","headers":{"anthropic-ratelimit-unified-5h-utilization":"0.41"}}}}
```

Golden response:

<!-- golden:usage.report_scoped.result -->
```json
{"result":{"accepted":true}}
```

The vault adds `credentialId` from its checked id and
`vouched: {principal: "enrolled:<name>" | "reserved:<module>", credentialId: <checked id>}`.
It sends `usage.observe` batches of at most 16 rows to insula, one after the other, over its
outbound module-attested connection as `reserved:claustrum`: a full batch at once, the rest
about every five seconds. The pending queue holds at most 256
credentials and coalesces each credential's readings: the greatest numeric
`observedAtMs` wins, with the latest received winning a tie. If either timestamp is
missing or non-numeric, the latest received wins and insula judges its validity. At
capacity a new credential evicts the least recently received pending credential.

Each batch gets one delivery attempt with a two-second deadline. No retries or disk
storage are involved. After a failed batch the next one waits for the five-second cadence,
and the readings behind it stay in the queue. Reports and credential reads never wait for insula. Health
metrics include `usageForwardedRows` (rows in batches with a complete insula reply,
including ignored rows), `usageDroppedRows` (coalesced, evicted or failed-delivery rows),
and `usageIgnoredReasons` (insula's ignored counts keyed by reason: the first 16 different
reasons of at most 64 bytes each, and all others together as `other`). Invalid or
incomplete replies count the whole batch as dropped. These counters are process-local.

`usage_report_scoped_wire_contract_goldens_are_checked` checks the golden examples;
`usage_report_scoped_insula_vectors_match_row_and_decode_ignored_reason` checks the
vendored insula contract, including its `unknown_credential` ignored reason.

## 5b. Reporting and clearing a provider login condition

`credential.report_condition` takes `{credential_id, record_version, reason,
provider_status, action_url?, enrollment_token?}`. The strings `reason` and `action_url`
are checked after authorization, not during decoding. `credential.clear_condition`
takes `{credential_id, record_version, enrollment_token?}`. Both operations reject
unknown fields with the `invalid_params` Error frame; neither accepts a handle.

Report checks, in order:

1. The caller must have `read` on the id, exactly as on the id form of
   `credential.report_auth_failure`. Unknown, ungranted and out-of-reach ids are
   indistinguishable (`not_found`). Neither operation invokes the limiter that records
   an alarm when too many requests target one handle.
2. The login must have an admitted refresh adapter. API keys, other record kinds and
   unreadable login envelopes are refused with `condition_not_admitted`. This does not
   quarantine the record. `needs_reauth` and `retired` logins remain eligible.
3. The adapter must admit the reason (`condition_not_admitted`). Currently only
   Antigravity admits conditions: `provider_verification_required`, `provider_ineligible`
   and `provider_suspended`. `provider_suspended` means Google suspended the account's
   access; a new sign-in doesn't lift it, only Google's appeal does.
4. `provider_status` must be 403 (`condition_status_refused`).
5. A link is optional for `provider_verification_required`, and forbidden for
   `provider_ineligible` and `provider_suspended`. The absolute URL must use `https` and the exact host
   `accounts.google.com` (case-insensitive); no userinfo, explicit port (even `:443`),
   or fragment. It must be at most 2048 bytes, all printable ASCII `0x21`–`0x7E`.
   Violations give `condition_link_refused`.
6. The stored version must match `record_version` for the report to apply.

On the vault holding the login, checks 2–6 use the same row inside the write transaction.
An id deleted and recreated during an admitted call returns `not_found`. A report sent
after the delete and recreate is complete can land on the new login if its version
matches. An identical repeat or version mismatch returns `{accepted: true}` without
applying a change. A new reason starts a new `since_ms`; replacing only its link keeps
the time. A refusal returns `{accepted: false, error: {code, class}}` inside `result`.

Clear checks authorization and the same incarnation and version fence, not adapter,
reason or login state. The result is `{cleared: true}` if a condition was removed,
`{cleared: false}` if none was set or the version differed, or
`{cleared: false, error: {code, class}}` on refusal.

A condition neither changes the login's state or version nor changes token serving.
An applied report or clear appends one corresponding audit row. Successful validation
and an unchanged incarnation give one applied or unapplied condition diagnostic, with
null `detail`. A refusal adds neither, apart from the existing authorization diagnostics.
The link is stored verbatim, not included in errors, diagnostics, debug output or audit
payloads. Dispatch each mutation once: a lost reply is not grounds to replay it.

### Reading a condition

On `credential.list_scoped`, a row covered by `read` or `list` includes
`condition: {reason, since_ms}` when set. A row covered only by `sign` or `open`
omits the member. Scoped rows never include the link or the reporter. The reason
is an open string when reading; `since_ms` is an integer in `0..=2^53−1`.

For a row with a visible condition, the scoped digest appends byte `4`, then
`push_string(reason)`, then `push_string` of `since_ms` in decimal. This extension
comes after the plan-tier extension (byte `3`), if present, and before the
`fusiform_provider_id` frame. A row without a visible condition adds no bytes.
`auth.watch_scoped` uses the same digest and sends the same notice shape as
before; changing only the link sends no scoped notice.

`admin.status` includes `condition: {reason, since_ms, action_url?}` only on
conditioned credential entries. `ck auth status` and `ck auth list` show the reason,
time in milliseconds, and link when set. The human output shows marked shared
copies with a reminder to clear the condition at the home vault. The v1
`ck auth list --json` inventory still lists only local rows. Every row has a
`condition` field: `null` if unset, otherwise `{reason, since_ms, action_url}`,
with `action_url: null` when absent. The daemon-free inventory can read an older
vault without condition tables; it shows no conditions and does not migrate the
database.

### Operator clear

`admin.op` kind `clear_condition` authenticates the body
`{op: "admin.clear_condition", v: 1, credential_id}`.
`ck auth clear-condition --id <credential id>` calls the same operation. It removes
a local condition and appends one audit row naming the operator, returning
`{cleared: true}`. It returns `{cleared: false}` without an audit row when nothing
was set. An unknown id is refused with `credential not found`; a shared copy is
refused with `condition_home_owned/permanent` because it must be cleared at the
home. These are `admin_refused` route errors, not consumer `result.error` replies.

### Producer samples

The vault's consumer replies are pinned in
`crates/credentials-module/tests/fixtures/login-conditions-v1/consumer-ops.json`.
Regenerate them and their checksum with `CK_EMIT_CONDITION_VECTORS=1 cargo test
--locked -p claustrum-daemon --features credentials-core/test-support --lib
consumer_condition_producer_replies_and_local_outcomes_are_pinned`.
The scoped (plain, marked, marked with a dated plan, and sign-only) and connector
replies are pinned in the same directory's `surfaces.json`. Use the same command
with `login_condition_surface_samples_are_producer_generated_and_pinned` as the
test filter to regenerate those samples and their checksum.

## 5c. Reading GitHub Copilot quota (`credential.copilot_usage`)

`copilot-usage/v1` advertises a management query for the reserved Usage Limits
module, whose route principal is `reserved:insula`.
On the ordinary local route it accepts exactly `{"credential_id":"copilot:github"}`
(a labelled Copilot sign-in also works). A missing or wrongly typed parameter, or
an extra field, is a transport `invalid_params` error. No handle or enrollment
token is accepted. An effective exact or category `read` grant is required;
a settings-only pin or another computer's authority does not qualify.

Unknown, ungranted, inactive, remote, moving, and non-Copilot logins all return
`not_found`/`permanent`, as do other principals. Normal vault lock and grant
revocation readiness errors still apply. The vault checks the grant and the
same active local credential incarnation and record version again before
returning a provider result.

A provider HTTP 200 returns `{status:200, observed_at_ms, usage}`. The observation
time is a Unix millisecond integer. Other HTTP statuses return only
`{status, observed_at_ms}`. The vault doesn't follow redirects. An oversized body,
transport failure or unusable 200 body returns `refresh_failed`/`transient`.

`usage` may contain `access_type_sku`, `token_based_billing`, `quota_reset_date`,
`monthly_quotas`, `limited_user_quotas`, and `quota_snapshots`. The date is a
calendar date or RFC 3339 timestamp. Monthly and limited quotas contain only
numeric `chat` and `completions`. Snapshots contain only `premium_interactions`
and `chat`, each projected to numeric `entitlement`, `remaining`, and
`percent_remaining`; numeric `credits_used` and `overage_count` (also accepted as
short numeric strings, retaining their type); `quota_id`; and boolean `unlimited`.
The SKU and quota ID are short identifiers. Absent fields are omitted, explicit
nulls remain null, and unrecognized fields never appear. The result needs a quota
value or an unlimited quota, unless the SKU is exactly `subscription_ended`.

There is one attempt per local login every 900,000 milliseconds. The vault
records the attempt before making the request, so even a failure or a restart
does not reset the interval. A refused attempt returns
`{"error":{"code":"rate_limited","class":"transient","retry_after_ms":900000}}`
with the remaining wait in milliseconds. There is no cached quota reading, no
login renewal or invalidation, and no change to what `credential.get_scoped`
serves. For this operation the vault uses the GitHub sign-in only to authenticate
the fixed request to GitHub. The [producer examples](../crates/credentials-module/tests/fixtures/copilot-usage-v1/README.md)
show the result envelope and projection.

## 6. Health

The supervisor's health probe reports a cached snapshot recomputed every 5 s off the
probe path, so it never contends with serving. Worst-case staleness is ~35 s when
combined with the prober's own cadence.

A `route.bind` and the Goodbye of a route can wait for a write to reach the disk. A ping or
a `health.check` that arrives meanwhile is answered without waiting, so these two may
overtake the bind or the Goodbye. All other frames keep their order and wait behind it. Once
64 of them wait, the vault reads no further frame until the bind or the Goodbye is done, so a
ping or a `health.check` that comes after those 64 frames waits, too.

If the vault has been unable to connect to the federation hub continuously for at least
60 s, health is `degraded` and `detail` includes `bus_unreachable (hub)`. The timer starts
on the first failed initial connection attempt or the first poll that sees an established
connection unable to reach the hub. The next poll that sees a successful connection clears
the reason. The detail is `bus_unreachable (hub: moving)` when a hub move is in progress, or
`bus_unreachable (hub: unreachable)` when the bus client reports that a configured hub cannot
be reached. `not_set_up` means this computer has no hub configured: it clears the outage
timer, adds `metrics.hub: "not_set_up"`, and does not affect health status, `detail`, or
`summary`. A link that was never started, a deliberate idle disconnect, and a refusal because
the vault lacks permission to connect to the hub are also not outages.

If the vault could not read the permission removals that were made while it was off for at
least 60 s after its start, health is `degraded` and `detail` includes
`permission_removals_unread`. Until they are read, permissions given on an approval card are
refused with `grant_revocations_pending`; permissions set on the command line or declared by
a module keep working. The reason clears as soon as they are read.

A `failing` store or refresher still takes precedence. The vault starts and continues to
serve operations that don't need the hub.

Every answer that isn't `ok` carries a `summary` with the next step at the end. Older
readers use this sentence. The names above stay in `detail` for support and for programs.

For translation, `health.check` also carries `causes` when there is advice to give, even
when a recovery warning alone leaves the status `ok`. Each entry has only `code` and
`group` from the vault's cause list, never a path, account name or credential id. The
vault sends up to eight, most important first. A failing vault puts its own failure first;
otherwise open account requests take priority over sign-ins, sharing and recovery.
Use `status` to decide health, not the presence or absence of `causes`.

The `summary` for `needs_reauth`/`corrupt` names logins that need signing in again and ends
with the next step for doctor: a `ck auth login` command with `--replace`. A single ID that
matches the login catalog supplies the command's values; otherwise it uses literal
`<provider>` and `<id>` placeholders. If an ID doesn't tell which provider its login is from
(it names another one, or none, or the vault hasn't opened the record yet), nothing is offered
for it: the summary ends with `ck auth usable` if no other listed login has a command. That
command opens the records and says for each how to sign in again. Unreadable records are named first, before the login
sentence when both states are present, with no command of their own. Each list shows at most
three IDs. With several logins the sentence is `<n> logins need signing in again: <names>.`,
then what to do with the words `that usually fixes it`, and at the end one or more commands,
each in backticks and separated by `; `. The names go before a second command does. The summary has no control characters and fits within the protocol's summary
bound; to fit, the vault may omit IDs, use the placeholder command, or compact the counts.
In this state `detail` holds only the operator suffixes -- the overdue-intent text and the
hub text, joined with `"; "` -- and never a backticked command. (An open request about the
account, below, moves the advice there.) The metric counts and ID
samples do not change.

An active login whose renewal has failed for more than 24 hours raises `ok` to
`degraded` and never lowers `failing`. The time runs from the first failure to the newest
one, and a successful renewal ends it. The login stays `active`, and the vault keeps
trying. The summary names up to three of these logins and the date of the first failure,
before any other advice; without other advice it ends with the sign-in command. To fit
the summary bound, the vault may give only their number or leave them out. There is no
metric for them. `admin.status` reports the same `status`, without naming the logins.

An active local Claude token with a current end date counts as ending soon when the end is
within 30 days (inclusive) or has already passed. A `needs_reauth` row counts only in the
sign-in-again group. Any other login that can't be renewed (Devin, DigitalOcean, or a
generic MCP login without a refresh token) never counts as ending soon, because some of
them last only hours or a month; when its end has passed, it counts as
`needs_reauth` in the health report and in `admin.status`, although the stored state stays
`active`: the clock may be wrong. Health doesn't open the record. It goes by the
name of the record's renewal adapter, which the vault keeps beside it in the open, and not by
the id, so a name of the operator's own changes nothing. A login whose id names another
provider than its own counts as well. Its end date is left out of every reply, because a program would
send the person to the provider that the id names, and the advice names no provider for it. Shortly after
an update the vault notes the adapter of every stored record once; until then no login counts
by its date. Ending soon raises `ok` to `degraded` and never lowers `failing`.
`metrics.tokenEndsSoon` and `metrics.tokenEndsSoonIds` report the count and a bounded
sample of IDs in deadline order (ties by ID). Both are present on a readable store, with
`0` and `[]` when no rows qualify; both are absent on an unreadable store.

The summary names the earliest UTC end date and may suggest replacing the sign-in. It
has at most one backticked command, always last. If a login already needs sign-in again,
the ending-soon sentence comes first with plain-text commands, and the sign-in-again
command keeps the backticks. A two-step create-then-remove remedy is always plain text;
an ID that is not safe as a single shell argument is shown as `<id>` in commands. To fit
the summary bound, the vault may shorten or omit the ending-soon advice before shortening
the sign-in-again advice.

**Requests about the account.** When this computer is signed in to an account
(`machine.json` with the matching key in the vault), the vault reads the account's notices
in the background: within a minute after its start or after a sign-in, then about every 60
minutes, and every 5 minutes while a request is open. `metrics.accountRequestsOpen` is the
number of open requests. It is absent while nothing has been read since the start or since
the last change of the sign-in. A request ends only by the service's word, never by the
clock, because it can be held beyond its time. When the service answers `account_deleted`,
`machine_revoked` or `machine_not_found`, the vault drops everything it has read, the metric
is absent again, and the reading stops until the sign-in changes or 24 hours pass. The same
wait follows a second 401 or 403 in a row, for which the vault took a fresh token. The 24 hours
also pass while the computer sleeps. After any other failure, and after a first 401 or 403, the
vault reads again after 5 minutes, and later after 10, 20 and 60. If the vault can't read or
understand `machine.json`, it doesn't know whether the computer is signed in: what it has read
stays, and it asks the service nothing until it can. An open
request raises `ok` to `degraded`, and the summary holds only the first of these sentences
that applies:

| Open request | Sentence |
|---|---|
| the account is to be deleted | "Somebody asked to delete your account." |
| a link with another account | "Somebody asked to link another account to yours." |
| a device wants to join | "A new device wants to join your account." |
| a device is to be removed | "Somebody asked to remove a device from your account." |

With several, the sentence ends in "and 1 more request is open." or "and N more requests are
open." Then follows "If that wasn't you, stop it in Alfonso or with
`ck account devices list`.", or `ck account delete --cancel` for a deletion. While this text
stands in the summary, the vault's other advice is at the start of `detail`, without backticks. A vault
that is `failing` or locked keeps its own report; `failing` still has the metric. Any other
failure to read the notices changes no health. Names in a notice, such as the device's, are
text that a stranger chose: the vault never shows, logs or stores them.
`account_warnings_tests.rs` checks this section.

**Saved keys sync.** A missing paired computer's sync key entry by itself leaves
health `ok` and only adds “saved keys aren't syncing with a paired computer yet”
to `detail`. A degrading sync condition raises `ok` to `degraded`. The report
shows one sync sentence, taking the first active reason in this order:
`own_item_unreadable`, `update_needed`, `list_too_large`, `key_unverified`, then any
other degrading condition. The sentence goes in `summary` unless sign-in or account advice has
that place, in which case sync advice goes in `detail` without backticks.
`ck auth sync status --json` still uses `sync_degraded` in `health` when sync is
degraded.

**A locked vault.** On a Linux server the vault's key can be behind a password that a
person enters once after each restart of the computer. Until then the vault is registered
and answers, but it has no key. Its health is `degraded`, never `failing`:

```json
{ "op": "health.check", "status": "degraded",
  "causes": [{"code": "password_needed", "group": "vault_locked"}],
  "summary": "Locked. Enter the vault's password with `ck auth unlock`.",
  "detail": "Locked. Enter the vault's password with `ck auth unlock`.",
  "metrics": { "locked": "password_needed" } }
```

**A vault whose key is gone** is closed in the same way, on every system. `summary` and
`detail` say what brings the key back, and `metrics.locked` has the reason. They are the same
text, except when it names a long path: a summary has at most 200 characters, so it then leaves
the path out.

| `metrics.locked` | When | Sentence |
|---|---|---|
| `password_needed` | nobody has entered the password since the computer started | as above |
| `key_missing` | no key on this computer opens the vault, and it has a recovery key | "The vault's key can't be found on this computer. Bring it back with your recovery key: run `ck auth recover`." With Windows Credential Manager, "Windows forgets it when somebody else resets your password." stands between the two; with a key that systemd encrypted, "An update of this computer's firmware or of Secure Boot can do this." |
| `key_missing` | the same, without a recovery key | "The vault's key can't be found on this computer, and this vault has no recovery key. If a backup of this computer has the key, restore it. Without the key, nothing in it can be opened." With Windows Credential Manager and with a key that systemd encrypted, their sentence from the row above stands in the place of the one about the backup. |
| `key_missing` | the vault's folder has moved, and its key was encrypted by systemd for the old path | "CortexKit's folder has moved: it was at `<old path>`. The key opens only there. Give the folder its old path back (a mount, not a link), or use your recovery key: ck auth recover." Without a recovery key it ends after "(a mount, not a link)." |
| `key_missing` | the same, and the vault never held anything (not on Windows) | "The vault's key can't be found on this computer. Nothing is saved in this vault yet: run `ck auth bootstrap --replace-empty`." |
| `key_missing` | the vault uses a key file | "The vault's key file `<path>` can't be found or doesn't fit this vault. Put it back, or run `ck auth recover` with your recovery key." Without a recovery key it ends after "Put it back." |
| `key_store_unavailable` | the Linux keyring or Windows Credential Manager is locked or doesn't answer | "This computer's password store is locked or doesn't answer. Unlock it, then the vault opens by itself." |

Read `metrics.locked`, not the sentence, to tell the reasons apart, and treat an unknown value
as a closed vault. The value can change while the vault is closed. A vault that was never set
up isn't closed in this sense: it still ends with an error. So does a macOS vault whose login
keychain is locked or has another vault's key. On the wire the reason is only in the health.
Every refusal below has the same code and class for all of them, and where a refusal has a
`message`, it is the sentence of the present reason.

`metrics.locked` is absent in every other state, and no other metric is present in this one.
While it is locked, the vault:

- accepts a route, but refuses every request on it with `vault_locked`, class `transient`,
  in the shape that operation's refusals already have: `result.error.{code, class}`; one
  `results[i].error` for each item of `credential.get_many`; also `message` for
  `operator.op`, `sync.resolve`, `login.*`, `gateway.create`, `apikey.create` and
  `key.create`. A subscription is refused once and not held;
- refuses `admin.challenge` and `admin.op` with an `admin_refused` `Error` frame whose
  message is `vault_locked/transient`;
- refuses its agent-data service with that role's own code, `unavailable`;
- checks nothing about the caller, so an unknown handle or operation gets the same answer.

The closed state ends by itself. Once the password is entered, or a look finds the right key
(every 5 seconds, on macOS every 30), the vault closes its open routes with a Goodbye and starts to
serve in the same process. A consumer sees what it sees when the vault is updated: open the
route again. Retry `vault_locked` with backoff, as before; it can take until a person comes.
To go on as soon as the vault opens, keep the refused route open and wait for its end
(`push_events` in subc-client-rs: its receiver closes with the route), then open a new one.
Keep a slow retry beside it in case the notice is lost.
(`locked_frames_tests.rs` checks each shape.)

`storeReadable: false` **omits** the metric counts rather than reporting zeros — a
database outage must not be plottable as "0 active credentials", which is
indistinguishable from an empty vault.

`auditSeq` and `auditTipMac` publish the global audit chain tip. An external witness that
records the tip over time can detect truncate-and-reappend tampering, which the chain
cannot detect alone: a backward-linked MAC chain verifies its own prefix, so deleting a
suffix leaves a chain that still verifies. **The witness must record the GLOBAL tip** — a
credential-filtered query witnesses only its own slice, and a truncation outside that
slice is invisible to it.

---

## 7. What the vault will not tell you

Stated so nobody waits for it.

- **Which handles exist.** Unknown and revoked are one answer.
- **Whether a provider will still honour a credential.** Only spending a token answers
  that, and for rotating providers spending it invalidates the copy we hold — so no dry
  run exists even in principle. `needs_reauth` is the signal, and it arrives only after
  someone spends a token and reports.
- **Why a credential was refused, over the wire.** The reason is recorded locally in
  `auth_events` for the operator (`ck auth events`); the wire answer stays uniform so it
  cannot be used to enumerate. Identical consecutive observations for the same credential
  share a row with a repeat count and first and last times. Up to 64 ordinary rows are kept
  per credential, in addition to the retained `scoped_first_use` markers. Neither the rows
  nor their counts or time ranges are returned over the wire.

---

## 8. Where the source of truth is

If this document and the source disagree, the source wins and this document is a bug.

| fact | source |
|---|---|
| classes and codes | `claustrum-daemon/src/read_surface.rs` (`ErrorClass`, `ErrorBody`) |
| frame envelope shape | pinned by `error_frame_shape_is_pinned` |
| class set | pinned by `error_class_wire_strings_match_pinned_set` |
| status key set | pinned by `the_status_wire_key_set_is_a_contract_and_a_rename_obliges_an_announcement` |
| request shapes | pinned by the request-shape tests in `read_surface.rs` |
| `auth_events` vocabulary | `credentials-core/src/audit.rs` (`AuthEventKind`), documented in the operator runbook |
| the class list in §1 | pinned against source by `the_wire_contract_doc_names_every_error_class` |

---

## 9. A daemon restart is silent, so impose a per-call deadline

Every consumer holding a route binding across a restart of this module must impose a
per-call deadline. Without one it hangs forever, and the hang is invisible to both sides.

The mechanism, because the obligation is not guessable from the wire spec: the supervisor
protocol validates every nonzero-channel frame against a per-slot binding epoch installed
at `route.bind`. After this daemon restarts, a consumer reusing its cached binding carries
a pre-restart epoch, and every frame it sends fails that check and is silently dropped.
It is never answered with an `Error` frame, because a module-emitted error would land in
the correlation space of whatever now legitimately holds that channel. The consumer
receives nothing: not a refusal, not a close, not an error.

A rebind-on-error arm is necessary and not sufficient, because no error arrives. The
deadline converts silence into an event that arm can act on:

```
per-call deadline expires  ->  classify as retryable
                           ->  clear the cached binding
                           ->  reconnect and re-bind
                           ->  later attempts can reach the restarted vault
```

The Rust client uses one deadline per unary attempt. It includes the route queue,
the route open, and the reply. A handle read retries transport failures, not a
classified vault refusal. Neither client resends a usage report after losing its
reply.

The vault's diagnostics cannot tell you which happened. Every refusal on the scoped-read
path writes to `auth_events`, so an empty table proves no scoped read reached a refusal
point. It does not prove the call was served: a frame dropped at the epoch check never
reaches the read surface. Empty means arrived-and-succeeded or never-arrived, and only the
consumer's side can distinguish them.

---

## 10. `credential.open`

`credential.open` accepts `{credential_id, enc_b64, ciphertext_b64, info_b64, aad_b64, enrollment_token?}` with no extra fields (including `handle`). All byte fields use `base64::engine::general_purpose::STANDARD`, the same strict, padded standard-alphabet decoder as `credential.sign`. The reply is `{result:{plaintext_b64,key_id}}`; `key_id` equals the same record's `credential.public_key` reply, derived by `credentials_core::signing::key_id_for_public`. A KEM public-key reply has `algorithm: "x25519"` and `public_key_hex`.

Checks run in order:

1. Shape decode (a transport `Error` frame with code `invalid_params` and **no class**, per §1a).
2. Combined encoded length at most `ENC_BOUND = ceil(MAX_SIGN_PAYLOAD / 3) * 4 + 12`,
   then standard base64 decode (malformed byte field: `malformed_encoding`, permanent).
3. Combined decoded length at most `MAX_SIGN_PAYLOAD` (1 MiB), otherwise
   `sign_payload_too_large`, context_overflow.
4. Connection-scoped refusal counter gate (`open_rate_limited`, transient, without delay or disconnect).
5. Scoped authorization for `open` (`not_found` on unknown or unauthorized id).
6. KEM kind fence (`kind_not_signable` for a token key, `kind_not_openable` for
   other non-KEM records; both permanent).
7. For `kem:bus-seal:<n>` only, check the decoded `info` domain (`bus_seal_info_domain`, permanent).
8. PKCS#8 parse and fresh RFC 9180 base-mode receiver opening sequence zero
   (`open_failed`, permanent, identically for invalid encapsulation, wrong recipient,
   modified ciphertext, mismatched aad or info, and invalid stored key material).

Each step runs only after its predecessors pass. `not_found` refusals at step 5
alone increment the connection counter; it recovers after 60 seconds.

For bus-seal keys, the vault chooses the required ASCII prefix from the resolved
principal, never from the request: `reserved:ckbus` must use `ck-bus-seal/v1/ckbus/`,
and `reserved:engram` must use `ck-bus-seal/v1/engram/`. At least one byte must
follow that prefix. The vault passes the entire decoded `info` to HPKE unchanged.
Other KEM keys leave `info` uninterpreted. For all keys, `aad` and any bytes after a
required prefix are uninterpreted: the vault does not inspect machine identity or
verify a signature inside the plaintext. See §18 for the bus-seal grant rules.

Example request and reply, taken from the producer's
`crates/credentials-module/tests/fixtures/enrollment_wire_contract.json`:

```json
{"aad_b64":"cm93OjQyfGNvbm46N3xyZWNpcGllbnRzOqChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/","ciphertext_b64":"ZbKhMI+TD2ckFKtRYEc4Au/mxq/Mc2QwtibT12l8LkxNq00=","credential_id":"kem:wire-fixture","enc_b64":"evA98Vni11dRwaiOtanoeYjxONznWW69o61/C7BKhzQ=","info_b64":"cGxleHVzLXNlbnQtdGV4dC92MQ=="}
```

```json
{"result":{"key_id":"a0289810032eb417","plaintext_b64":"SGVsbG8sIFBsZXh1cyEg8J+Riw=="}}
```

This opens to `Hello, Plexus! 👋`. The fixture uses RFC 9180 base mode with
DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305 (suite IDs
`0x0020 / 0x0001 / 0x0003`) at sequence zero. Its `hpke` block records the
recipient public key, encapsulated ephemeral public key, test-only ephemeral input
keying material (IKM), info (`plexus-sent-text/v1`), aad and plaintext. The aad is the
UTF-8 bytes of `row:42|conn:7|recipients:` followed by these 32 bytes (hex):
`a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`.
The generator uses publicly known synthetic keys and a fixed ephemeral IKM only for
reproducibility; real senders must use fresh randomness. Regenerate just this fixture
entry with `UPDATE_FIXTURES=1 cargo test -p claustrum-daemon --lib
tests::key_and_scoped_wire_fixture_pins_real_success_replies -- --exact`, and verify
the independent receiver and sender with `python3 scripts/hpke-independent-open.py`.
The entry's `refusal_cases`, `refusal_requests` and `refusals` arrays correspond by
index and pin the real dispatcher's permanent error replies.

The producer's [`bus-seal-v1` samples](../crates/credentials-module/tests/fixtures/bus-seal-v1/README.md)
also pin successful opens for each principal, refusals when the callers exchange
their `info` domains, and a refusal for a bare prefix.

## 11. Cookie deposit (`credential.deposit_cookie`)

A supervised module identified by its route-bound `reserved:<module>` principal
and granted `category browser-session deposit` may write its own cookies, but not
read them with that grant. It may send:

```json
{"method":"credential.deposit_cookie","params":{"id":"cookie:example.com:work","cookie":"session=abc","consent_ref":"consent-123","email":"me@example.com"}}
```

Only `id`, `cookie`, `consent_ref` and optional `email` are accepted. Missing or null
`email` means no identity on create and preserves identity on replace; present email
is stored as both account_id and email and disclosed to browser-session readers.
Unknown fields (including enrollment_token), missing required fields and wrong types
return a transport Error frame with `invalid_params`, a fixed non-secret detail,
and no writes. Admission order is decode, id grammar, payload grammar, then Deposit
authorization; no grant widens either grammar.

The id matches
`^cookie:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?:[A-Za-z0-9._@+-]{1,64}$`
and is at most 255 UTF-8 bytes. Cookie length is 1..=16384 bytes, allowing HTAB,
0x20..0x7E and UTF-8 bytes >=0x80 but excluding all other controls and DEL.
Consent reference is 1..=128 bytes in 0x21..0x7E. Email is 1..=254 bytes,
nonempty after Unicode trim and without control characters; no address syntax is
required. Because the cookie is a JSON string, it is stored as UTF-8. The cap counts
bytes, not characters. Non-UTF-8 obs-text requires operator `ck auth put --payload-file <path>`;
byte identity with operator put holds for UTF-8 input.

Success bodies are exactly:

```json
{"result":{"id":"cookie:example.com:work","outcome":"created","record_version":1}}
{"result":{"id":"cookie:example.com:work","outcome":"replaced","record_version":2}}
```

The cookie is never echoed. A creator can replace only its own record; creator is
write-once, including across operator replaces. Existing operator or NULL-creator
rows are not taken over. Creates assign exactly browser-session; replaces preserve
categories, grants and birth time. Deposit grants authorize no reads, key operations,
or admin operations and are omitted from list_scoped operations, grants, grant_tuples
and view. A best-effort `scoped_first_use` auth_events row records the first committed
deposit for each (credential id, principal, deposit) tuple. It is written only after
commit so an ownership refusal or failed audit cannot appear as successful use.

Every post-decode refusal is a Response frame with
`{"result":{"error":{"class":"permanent","code":"not_found"}}}` shape.
`invalid_id`, `invalid_payload`, `not_found` and `not_permitted` are permanent;
`store_error` is transient (store, lease, I/O, shutdown, audit-append or version-guard
failure). Refusals mutate no credentials, categories, audit or first-use rows.
For each refusal, the vault attempts one bounded diagnostic in the trimmable
`auth_events` table, without secret bytes. Authorization uses subject
`credential.deposit_cookie` with the scoped diagnostic reason `no_grant`, `not_found`,
`uncategorized`, `wrong_kind` or `store_error`. A failed grant lookup returns
`store_error` / `transient`; other authorization denials return `not_found` / `permanent`.
Input validation uses the same subject with `deposit_cookie_invalid_id` or
`deposit_cookie_invalid_payload`. Write refusals use the validated id with
`deposit_cookie_not_permitted` or `deposit_cookie_store_error`. Diagnostic failure
never changes the reply.

A successful write and audit append commit in one transaction. Audit operations are
`deposit_cookie_create` and `deposit_cookie_replace`, actor/source/created_by are the
same `reserved:<module>` string, and alarm is false. First compute a lowercase
hex SHA-256 consent commitment over:

```text
UTF8("ck-deposit-cookie/v1") || u32be(len(UTF8(id))) || UTF8(id)
|| u32be(len(UTF8(consent_ref))) || UTF8(consent_ref) || SHA256(UTF8(cookie))
```

The inner SHA-256 is 32 raw bytes, not hex. Independent vector: id
`cookie:example.com:work`, consent_ref `consent-123`, cookie `session=abc` yields
`4b5a1cb62c56fc15d6dda4e1cd4ded71770ccb9f847e8fe1e254b01ea6837140`.
The persisted `payload_hash` is a keyed fingerprint of the UTF-8 hex commitment,
using the audit payload key described in [the architecture](architecture.md#5-audit-and-diagnostics).
The unkeyed commitment is not persisted in new audit rows: it would let a database
reader test cookie guesses. Historical rows retain their original commitment.

**Trust line:** the vault trusts the depositing module's consent attestation and
cannot see the consent card. The grant is not evidence that a card was shown.
The hand-authored fixture `deposit_cookie_wire_contract.json` pins these bytes;
fixture regeneration requires `UPDATE_FIXTURES=1` and a reviewed diff.

## auth.watch_scoped — held scoped-inventory changes

`auth.watch_scoped` accepts exactly the `credential.list_scoped` params, including
optional `enrollment_token` (token identity takes precedence over the route principal;
a bad token never falls back). It uses the same principal resolution and grants.
Send a route `REQUEST`; SUBSCRIPTION (flag bit 7) is accepted but **not required**,
since the current Rust and TypeScript SDK subscribe methods send ordinary requests.
The watch is an ordinary in-flight request; the manifest remains
`Concurrency::ModuleManaged` with 32 in-flight requests per route.

The vault sends one JSON body per `STREAM_DATA` on the request's correlation id,
route channel and binding epoch. Each notice is sheddable (`ADMISSION=2`):

```json
{"kind":"changed","epoch":"0123456789abcdef0123456789abcdef","seq":1,"view":"<base64>","keys":"<base64>"}
```

- `epoch` is a random 128-bit hex id shared by all watches in one daemon process.
  A restart changes it. `seq` counts emitted notices within this watch, starting at 1.
- Every open or reopen immediately sends seq 1 with the current digests, even if
  the caller previously watched the same route. A change while disconnected is not
  hidden by a remembered cursor.
- `view` is exactly the `credential.list_scoped` view for this caller, computed by
  `list_scoped_view`, not a second digest definition. Learning a visible `github_app`
  pair or attestation changes `view`, not `keys`; recording the same pair again
  changes neither. The webhook companion enters neither digest. A visible
  `charge_allowance` change moves `view` but not `keys`; the notice carries
  digests only, not the allowance itself. Replacing a visible local static API or
  gateway key moves `view`, not `keys`, even if the same value is written again.
  A change in the visible `same_key` alone also moves `view`, not `keys`; read
  `credential.list_scoped` to see the new reference.
  Token-only OAuth renewal and remote-login version changes alone stay quiet.
- `keys` is standard padded base64 SHA-256 over the bytes of
  `claustrum.watch_scoped.keys.v1`, byte `1`, a big-endian u32 row count, then each
  reachable signing/KEM row sorted by id bytes: its id as big-endian u32 UTF-8 byte
  length plus bytes, followed by its big-endian u64 `record_version`. Kind follows
  the sealed record, not the id prefix. The material itself never leaves the vault.
  A byte-identical `put --replace` still advances this digest. Token refresh versions
  do not participate in either digest.
- Committed store writes wake recomputation off the async reactor. Bursts coalesce
  over about 250 ms; a notice is sent only if this caller's `view` or `keys` changed.
  Losing grants yields the smaller (possibly empty) view, not an ending.
- While `credential.list_scoped` would answer `grant_revocations_pending`, a new watch is
  refused with it, without waiting, and an open one sends nothing.

An unauthorized open, or an open beyond the cap, gets the same `RESPONSE` body as
an unauthorized `credential.list_scoped`:
`{"result":{"error":{"class":"permanent","code":"not_found"}}}`. Revoking the
watcher's enrollment terminates its correlation with a `RESPONSE` carrying those
same body bytes, including after notices have been sent. Domain refusals do not use
the transport `ERROR` lane. No account enumeration is disclosed by a refusal.

There is one watch per route: opening another replaces it and ends the old
correlation with `STREAM_END`. The daemon-wide cap is **512** open watches. The health
metric `watchesRefusedForRoom` counts the opens refused at the cap since the start; the
refused caller can't tell. Both
`CANCEL` and route close stop the watch and free its slot, but route close is silent.
For `CANCEL` on a live watch the vault sends one terminal `ERROR` on the same
channel, route epoch and correlation, with body
`{"code":"cancelled","message":"request cancelled"}`. The client already settled
the watch when it cancelled and ignores the terminal. The daemon counts the
cancelled watch against the route's concurrent request and watch limits until
the terminal arrives or the route closes. `CANCEL` sends nothing if the watch
is unknown or already ending.
A channel-0 `PUSH` `module.draining` command ends all watches with
`STREAM_END` before routes finish draining and refuses new opens. Graceful daemon
`GOODBYE` also queues `STREAM_END` for every watch before the frame loop exits.

Clients distinguish three endings:

- A `RESPONSE` with a refusal settles the subscription. Decode it with the existing
  `credential.list_scoped` refusal decoder and judge it by its class. `transient`, such as
  `grant_revocations_pending`, may pass without a person: pause, longer each time, re-read
  the scoped account list and re-subscribe. How long it lasts is not promised; look at the
  vault's health if it goes on. Every other class is final: stop and do not reconnect for
  that refusal. The class as sent decides, whatever the code is.
  `not_found` before the first notice may also mean that the cap is reached or the vault is
  draining, so confirm it with one `credential.list_scoped`: if that answers, pause and
  re-subscribe.
- `STREAM_END` means the vault ended the watch (for example, drain or shutdown).
  Re-subscribe and re-read the scoped account list.
- A subscription rejected with `route_closed` means the route was lost. Reconnect,
  re-read the scoped account list and re-watch.

An answer that can't be read is none of these: a `RESPONSE` without a refusal, a refusal
without a `code` or without one of the four classes, or a confirming list that doesn't
decode. Stop and report it. A confirming list that gets no answer in the ordinary time limit
of a call, or whose route closes, is a lost route.

Older vaults answer this unknown operation on the `ERROR` lane with code
`unknown_method`. That unchanged response is the client's fallback signal to poll
`credential.list_scoped` instead. Sheddable notices are not an event journal: on a
route reconnect, reopen for a fresh seq-1 snapshot.

Sample notices emitted by the vault itself (a first notice and a change notice) are in
`crates/credentials-module/tests/fixtures/enrollment_wire_contract.json`. The `epoch`
field in them is replaced with a fixed placeholder, because the real value is random per
process; every other byte is what the vault sent. They are pinned by
`watch_scoped_wire_fixture_is_producer_generated`. Request-path tests in
`watch_scoped_tests.rs` cover both flag forms, metadata/key changes, refresh silence,
coalescing, per-caller visibility, uniform refusals, revocation, immediate snapshots,
replacement/grant loss, the 512/513 boundary and cancellation/close capacity recovery,
and termination before drain/shutdown.

## 12. Account worker token (`credential.account_token`)

The vault exchanges this machine's enrolled account machine key for a short-lived
worker token. A caller receives a bearer JWT for **one granted audience**, never
machine signing access. Request (optional fields may be omitted):

```json
{"method":"credential.account_token","params":{"audience":"cortexkit-runners","enrollment_token":"<consumer token>","min_ttl_ms":60000}}
```

`audience` is an exact string. The supported account-service audiences are
`cortexkit-runners`, `cortexkit-account`, `cortexkit-webhook-relay`, `cortexkit-hub`,
`cortexkit-account:backup-enable`, and `cortexkit-account:backup-read`.
Authorization uses the same scoped principal resolver as other scoped operations:
an explicitly presented enrollment token takes precedence over the route-bound
reserved principal; a bad token never falls back to ambient authority. Unknown,
uncovered, and unauthenticated callers receive the identical `not_found`/`permanent` body.

`cortexkit-hub` admits only the resolved principal `reserved:ckbus`. Hand grants for
any other principal are refused with `hub_audience_reserved`/`permanent` before any
write or audit row. Approved declarations from modules other than `ckbus` skip the
hub grant with a reason naming that reservation; other valid entries still apply.
At use time every other principal receives the uniform `not_found`/`permanent`,
even if a grant row already exists, without contacting the account service or
touching the token cache. An enrollment token cannot borrow ck-bus's route identity.

Both backup audiences admit only the daemon-stamped route principal `reserved:engram`.
Hand grants for anyone else are refused with `backup_audience_reserved`/`permanent`
before any grant or audit write. Declarations from other modules skip those entries
with a reason; Engram may declare either one. At use time other principals receive
the uniform `not_found`/`permanent` even with a grant row, without contacting any
service or showing a prompt. An enrollment token cannot assume Engram's authority.
A grant for one backup audience does not cover the other.

The sole grant form is operation `account_token`, selector kind `audience`, selector
exactly equal to the requested audience. Category, prefix, and wildcard coverage do
not apply. A read or sign grant cannot authorize this operation; an account-token
grant cannot sign arbitrary bytes or retrieve the machine key. Example operator grant:

```sh
ck auth grant --principal reserved:ck-motor --selector-kind audience --selector cortexkit-runners --operation account_token
ck auth revoke-grant --principal reserved:ck-motor --selector-kind audience --selector cortexkit-runners --operation account_token
```

Success, inside the ordinary `result` envelope:

```json
{"jwt":"<short-lived bearer>","expires_at_ms":1800000900000,"audience":"cortexkit-runners","account":"01K00000000000000000000080"}
```

Except for `cortexkit-account:backup-enable`, the JWT expires 900 seconds after the
account service's issuance time; its `exp` claim supplies `expires_at_ms`. It is kept
only in memory, shared across authorized
callers for an audience. A cached token is served only when its remaining life is
strictly greater than `max(min_ttl_ms, 60000)`. Otherwise a single-flight exchange
mints once; concurrent callers share that result, including a failure. `min_ttl_ms`
is a cache-bypass threshold, not a promise to extend the service's fixed lifetime.
Every call is authorized before touching the cache. Re-login/key changes invalidate
cache identity. JWTs are never persisted or logged.

The enrollment pointer is the owner-only, no-follow regular file
`~/.local/state/cortexkit/account/machine.json`. Its account/key id must be enrolled,
and its public key and optional `vault_key_id` must agree with the highest live
`signing:ck-account-machine:<n>` record. The vault ignores members it doesn't use, so
a newer `ck account` can add some. Missing, unsafe, malformed, unenrolled or
mismatched state refuses `account_login_required`/`auth_required`: run
`ck account login`. The file cannot grant signing authority or substitute another
private key.

Refusals use the ordinary `result.error` object with `code`, `class`, and optional
`retry_after_ms` (milliseconds, not seconds):

| Code | Class / remedy |
| --- | --- |
| `not_found` | `permanent`; no information about other grants or audiences |
| `store_error` | `transient`; the vault could not read its store, or the required backup-enable audit failed |
| `account_login_required` | `auth_required`; run `ck account login` |
| `machine_revoked`, `machine_not_found`, `account_not_active` | `auth_required`; re-login |
| `account_deleted` | `auth_required` |
| `invalid_request`, `auth_failed`, `signature_invalid`, `account_exchange_invalid` | `permanent`; signer/contract mismatch, fixed-text operator warning |
| `challenge_expired`, `challenge_spent`, `issuance_expired` | `transient`; a 409 fetches a new challenge and retries once within this call, then refuses |
| `rate_limited`, `exchange_disabled`, `account_check_unavailable` | `transient`; service `retry_after_s` is converted to `retry_after_ms` |
| `account_exchange_unavailable` | `transient`; network, unusable upstream response, or already-expired delivery |

For `account_deleted`, the CortexKit account was deleted. For cached audiences, the
vault stops asking the account service until this computer signs in again.

At either exchange stage, malformed response bodies and unrecognized service error
codes use `account_exchange_unavailable` / `transient`, including HTTP 400 and 403.
An HTTP status alone is not a recognized account-service verdict.

The vault sends no bearer on the exchange: challenge POST takes exactly
`{key_id,aud}`, redemption POST exactly `{key_id,aud,challenge,sig_hex}`. Before
signing, the sealed challenge must bind the expected account, key, `worker_token`
purpose, and audience. The full sealed string is signed verbatim in the normative
UTF-8 transcript without a trailing newline. Local vendored vectors and provenance
are in `crates/credentials-module/tests/fixtures/account-machine/`.

`auth_events` records idempotent `scoped_first_use` for each resolved principal /
`account_token` / audience. Each failed exchange attempt, including a retried 409,
records `scoped_read_refusal` with the account-service code and status. These are
trimmable diagnostics, not HMAC-chain appends: periodic mints never grow the
untrimmable audit chain. The chain still records operator grant changes.

### Turning on cloud backup

The vault advertises `backup-enable-token/v1` for the two backup audiences.
`cortexkit-account:backup-read` uses the ordinary cache, single flight, TTL rules,
and 900-second lifetime, without a prompt. `cortexkit-account:backup-enable` has a
300-second lifetime. It accepts `min_ttl_ms` but ignores it: one confirmation, one
token. The vault never caches the token, takes it from the cache, or shares the
exchange with another caller. A concurrent call while confirmation is in progress
receives `confirmation_in_progress`/`transient`.

For `backup-enable`, the vault checks the grant, reads and verifies the local machine
key, and requests and checks the account service challenge before asking the person.
It then tries for up to five seconds to look up the account name with a vault-only
`cortexkit-account` token: `GET /v1/machine/account` uses that token as a Bearer and
the reply must match the machine key's account. The vault takes the first method label
containing `@` in `email`, `google`, `apple`, `github` priority, preserving reply order
within a kind. Any lookup failure or unusable label leaves the name out; challenge
replies are not a name source.

The vault asks “Turn on backup of {computer} for your CortexKit account {account_name}.”
or “Turn on backup of {computer} for your CortexKit account.” Computer names come
from Connected Devices when available and otherwise from the machine enrollment
label. The vault cleans and shortens the names to keep the sentence display-safe;
no caller text is used. It never logs, persists, audits, or returns the account name.

The person has up to 290 seconds to answer through `operator.confirm`. A denial
returns `approval_declined`/`permanent` with `reason` and, for backoff, the supplied
`retry_after_ms`. An unavailable prompt returns `approval_unavailable`/`transient`
with `reason` (for example `timeout`, `no_presence`, or `unsupported_platform`).
Cancelling the request or closing its route withdraws a pending prompt and does not
redeem the challenge. The exchange does not continue in a detached task. A cancelled
request ends with the route `Error` `cancelled`; a closed route gets no reply.

After confirmation, the vault checks the grant again. If removed, the call returns
`not_found` without redeeming. Otherwise it signs and redeems the challenge. A 409
from redemption fetches one new challenge and retries once without asking again.
Before returning the token, the vault commits one `account.backup_enable_token`
audit entry with the principal and audience and no name or token. If this append
fails, the vault returns `store_error`/`transient` without the token. The recorded
requests, replies, and prompts are in
`crates/credentials-module/tests/fixtures/backup-enable-token-v1/`.
The upstream account-service exchanges are pinned separately in
`crates/credentials-module/tests/fixtures/backup-enable-vectors-v1/`.

### 12.1. Account identity (`account.identity`)

```json
{"method":"account.identity","params":{}}
{"result":{"account":"01K00000000000000000000080"}}
```

The only parameter shape is an empty object. The caller must be a supervised
reserved module with a manual `account_identity` grant for selector kind `audience`
and the exact selector `cortexkit-account`. Module declarations cannot request
this grant. An `account_token` grant does not confer this read, and an
`account_identity` grant does not confer `credential.account_token`, even for the
same audience.

The vault reads the same owner-only `machine.json` enrollment pointer and checks
it against the highest live `signing:ck-account-machine:<n>` vault key, including
its public key, just as when preparing to mint an account worker token. It returns
only the account, a canonical 26-character ULID. It does not sign, mint a token,
or contact the account service. The answer describes local enrollment, not whether
the account service would accept a token request now.

| Error code | Class | Meaning |
|---|---|---|
| `not_found` | `permanent` | The caller is unknown or lacks the identity grant. The vault does not check local enrollment. |
| `account_login_required` | `auth_required` | Local enrollment is missing, unsafe, malformed, or does not match the live vault key. Run `ck account login`. |
| `store_error` | `transient` | The vault could not read the grants or the key store. |

Byte-for-byte handler samples are in
`crates/credentials-module/tests/fixtures/account-identity-v1/`.

## 13. `credential.seal`

`credential.seal` seals one message to a caller-named X25519 public key in RFC 9180
**Auth mode** (mode 2), suite DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
ChaCha20-Poly1305 (KEM `0x0020`, KDF `0x0001`, AEAD `0x0003`), the same suite as
`credential.open`. The vault-held `KemKey` named by `credential_id` is the sender's
static key (skS); the request's key is the recipient's (pkR). The recipient opens the
message with the vault key's public half, which `credential.public_key` serves, and a
successful open proves the message was sealed by the holder of that key. The private
key never leaves the vault, and there is no operation that returns a raw
Diffie-Hellman value, a derived secret or an exported key: for a caller-chosen public
key that would be a key-agreement oracle.

Request, with no other fields (including `handle`):

```json
{"method":"credential.seal","params":{"credential_id":"kem:push","recipient_public_key_b64":"<32 bytes>","info_b64":"<bytes>","aad_b64":"<bytes>","plaintext_b64":"<bytes>","enrollment_token":"<optional>"}}
```

Every byte field uses the strict, padded standard-alphabet decoder `credential.open`
uses. The reply is `{result:{enc_b64,ciphertext_b64,key_id}}`: `enc_b64` is the 32-byte
encapsulated key, `ciphertext_b64` the AEAD output for sequence zero of a fresh
context, and `key_id` names the sealing key in the same format `credential.open` and
`credential.public_key` return. Every call uses a fresh ephemeral key.

Checks run in order, each only after its predecessors pass:

1. shape decode: an unknown or missing field is a transport `Error` frame with code
   `invalid_params` and **no class** (§1a);
2. size caps on the encoded text, before anything is decoded: a `plaintext_b64`,
   `info_b64` or `aad_b64` longer than its cap can encode to is
   `seal_input_too_large` / context_overflow, and a `recipient_public_key_b64` longer
   than a 32-byte key encodes to is `invalid_recipient_key` / permanent. The caps are
   `plaintext` at most 65536 bytes (`MAX_SEAL_PLAINTEXT`), `info` and `aad` at most 1024
   bytes each (`MAX_SEAL_INFO`, `MAX_SEAL_AAD`, all in `credentials_core::kem`);
3. base64 decode of every field: `malformed_encoding`, permanent;
4. the same caps on the decoded bytes (`seal_input_too_large`), then the recipient key
   must be exactly 32 bytes (`invalid_recipient_key`);
5. the per-connection refusal counter shared with `credential.open`: 16 refusals of
   either operation within 60 seconds refuse further calls `seal_rate_limited`,
   transient, until the window passes. Successful seals do not count;
6. authorization by an **exact** `seal` grant for the resolved principal (enrollment
   token first, then the route-bound reserved principal);
7. the record is read and must be a `KemKey`; a token key returns the permanent
   refusal `kind_not_signable`;
8. the seal. A low-order recipient point, whose shared secret would be all zeros, is
   refused here `invalid_recipient_key` with no ciphertext. A stored key that will
   not parse is `corrupt`;
9. one audit row (below), then the reply.

Steps 2 to 5 run before anything is authorized or read, so a malformed request never
touches a key. An unknown id, no grant, a revoked grant, a grant for another operation
(`read`, `open`, `sign`, `list`), a seal grant on a non-KEM record other than a token
key, and a store fault while reading the record all return the identical `not_found` / permanent
body. A store fault while checking the grant instead returns `store_error` / transient,
regardless of the requested key or its coverage. Both refusals count toward the refusal
threshold. A `seal` grant authorizes no other operation, and no other grant authorizes `seal`.

**A phone alert with the phone's secret.** `phone` is an optional member for a sender key
for phone alerts (§ 13a) only:

```json
{"phone":{"fingerprint":"<32 lowercase hex>","psk_id":"<16 lowercase hex>"}}
```

With it the vault derives the phone's secret and seals in RFC 9180 mode **AuthPSK** (mode 3)
with the same suite: `psk` is the secret and `psk_id` its 8 raw bytes. The reply has the
same three members. `info` must be `cortexkit-push-seal/v3/auth-psk`, and `aad` the byte
`0x03` followed by the 8 bytes of the key's id, as they start the alert's envelope
`0x03 || key_id || enc || ciphertext`. The text may have at most 2048 bytes; a longer one
is `seal_input_too_large`.

`phone` with another `info`, this `info` without `phone` (on any key), `phone` for another
key, a malformed `phone` (`null` too) and another `aad` are an `Error` frame with
`invalid_params` and no class. All of it but the key id in `aad` is checked before
anything is authorized or read. After step 7, a key without a root or another psk id is
`push_secret_unknown`/`permanent`. That isn't a new phone but a fault, since roots are
made with their keys, and the vault logs it once for each phone and start. Requests
without `phone` and without this `info` are checked and answered as described above.

`kem:vault-transfer:1` is reserved for federation, including hub login lists. No
grant can authorize `credential.seal` with this key: the store refuses such grants,
and the read surface returns the same `not_found` even if a legacy grant exists.

**Every seal is audited.** Before the ciphertext is returned the vault commits one
HMAC-chained row with `audit_log.op = seal`, the credential id, `payload_hash` set to
a keyed fingerprint of the decoded plaintext, and the resolved `reserved:<module>` or
`enrolled:<name>` actor. The plaintext is never recorded; the audit row has no column
for the recipient key, so it is not recorded either. If the row cannot be written, or
the key record was replaced between the read and the audit write, the ciphertext is
discarded and the call returns `store_error` / transient. A refused seal writes no
audit row.

Grants are exact-only, and the CLI and the store both refuse a category or audience
selector:

```sh
ck auth grant --principal reserved:prefrontal --selector-kind exact --selector kem:push --operation seal
ck auth revoke-grant --principal reserved:prefrontal --selector-kind exact --selector kem:push --operation seal
```

The grant operation arrives with store migration 18. A binary older than that
migration cannot read a store that holds a `seal` grant's operation name.

## 13a. Keys and secrets for phone alerts (`push.*`)

A vault that announces `push-psk/v1` serves these four operations, and takes `phone` in
`credential.seal` (§ 13).

Agent Coordination seals phone alerts with the KEM key `kem:mac-push:<n>`, where `<n>` is
a plain positive number. A key made by `ck auth mint-kem-key` (with `--replace` too) or by
`push.sender_key_next` is stored together with a **root**, 32 random bytes in the same
sealed record. It goes wherever the record goes: into a backup, through a change of the
master key, and away with the key. A key made without a root never gets one, and no other
KEM key has one. No reply, listing, log line or audit row holds a root, and
`credential.public_key`, the listings and `credential.status` don't mention it.

Each paired phone has its own secret for each key with a root:

```text
psk    = HKDF-SHA256(salt = empty, ikm = root, info = "ck-push-psk-v1" || fingerprint, 32 bytes)
psk_id = the first 8 bytes of SHA-256("ck-push-psk-id-v1" || psk)
```

The labels are ASCII without a terminator, and `fingerprint` is the phone's 16 raw bytes.

| operation | caller | reply |
|---|---|---|
| `push.secrets_read {}` (Query) | a paired phone, on its own `fed-phone:<fingerprint>` route | `{secrets:[{key_id,psk}]}` |
| `push.sender_keys_read {}` (Query) | `reserved:prefrontal` | `{keys:[{credential_id,key_id,public_key,has_secret,created_at_ms}]}` |
| `push.sender_key_next {}` (Mutate) | `reserved:prefrontal` | `{credential_id,key_id,public_key,created}` |
| `push.sender_key_retire {credential_id}` (Mutate) | `reserved:prefrontal` | `{outcome:"retired"}` or `{outcome:"absent"}` |

`key_id` is 16 lowercase hex characters, as `credential.public_key` returns it,
`public_key` is 64, and `psk` is base64url without padding. Every other caller gets the
uniform `not_found`/`permanent`: for the phone's operation that includes a paired app, a
simulator, a paired computer and every module. Unknown or missing parameters are an
`Error` frame with `invalid_params` and no class. A store fault is
`store_error`/`transient`.

**`push.secrets_read`** takes the phone from its route, never from the request. The list
has one entry for each active key with a root, newest first, and may be empty. It doesn't
need the phone to be registered for Fonso secrets, and it answers on every computer, whatever
`secret.home` says. An unpaired phone gets `phone_not_registered`/`permanent`, and
`pairing_unavailable`/`transient` means that Connected Devices didn't answer. The vault
can't see how the link to the phone is protected, so Connected Devices has to refuse this
call on a link that isn't quantum-safe. A read isn't audited; the phone's first one leaves
one row in the authentication events.

**`push.sender_keys_read`** lists the active keys, newest first. `has_secret` says whether
the key has a root. `created_at_ms` is an integer, the Unix time in milliseconds when the
key's row was made. An operator who replaces a key under the same id
(`ck auth mint-kem-key --replace`) doesn't change it. No other operation in this section
returns it.

**`push.sender_key_next`** counts the newest active key as the next one while an older
active key exists, and returns it with `created: false`. Otherwise it makes
`kem:mac-push:<n>` with the number after the highest one this vault has ever used, its
root, and the exact grants `read` and `seal` for `reserved:prefrontal`, in one transaction
with their audit rows. So while an older key exists, a repeated call after a lost answer
makes no further key, and a third key needs the retirement of an old one. That doesn't
cover a computer's first key: if the first call made `kem:mac-push:1` and its answer was
lost, a repeated call makes `kem:mac-push:2`. After a lost answer, call
`push.sender_keys_read` first, and call `push.sender_key_next` again only if the new key
isn't in the list.

**`push.sender_key_retire`** removes a key, its root, its handles and every grant that
names it, in one transaction with audit rows. It refuses the newest active key with
`push_key_in_use`/`permanent`. A key that doesn't exist answers `absent`. An id that isn't
`kem:mac-push:<n>` is `invalid_params`, and no other key is ever removed.

An older vault program that opens this store ignores the root. It drops the root if it
rewrites that record's body, for example when an operator edits the key's identity. The
key then counts as one without a root.

Samples from the daemon's handlers are in
`crates/credentials-module/tests/fixtures/push-secret-v1/`.


## 14. Federation between computer vaults

A rotating OAuth login has one **home**, vault A, until a person
[moves it](#moving-a-login-to-another-computer-federationlogin_move_). Vault B keeps a remote record and
fetches only an access token; it never stores the token in its database or receives an
OAuth struct or refresh token. Static credentials instead use an explicitly accepted sealed
transfer, or travel through [vault item sync](#vault-item-sync-v1) between a person's own
paired computers. A transferred key that is not marked "this computer only" on the receiving
vault takes part in that sync there like any other key. A remote record's home always holds the login
itself, never another remote record.

### Callosum vault-sharing switches and member grants

The switch on computer A for peer B means **B may use A's vault**. At daemon start
and on each `callosum.paired_devices_watch` full snapshot, A reconciles grants for
`fed-computer:<B>` at B's current `pairing_id`. An enabled `vault` share on a
`computer` creates `remote_read` on categories `llm-provider` and `connector` and
selector-free `secret_use` and `transfer_deliver`, with source `sharing_switch`. Switch-off, disappearance,
a non-computer class or a changed pairing revokes obsolete switch grants. Callosum reports `enabled`
only while at least one operation the operator approved for the switch is still in this
vault's manifest, so a vault build that stops declaring all of them reads as off, and a
later build that declares one again reads as on, with no operator action. The
reconciler handles both exactly like the operator turning the switch off or on.

Existing grants have source `operator`. The reconciler never changes or removes an
operator row, including an identical selector whose pairing is stale. All grant
creates/revokes for one snapshot and their audits commit in one transaction. A failed
read, refusal or undecodable snapshot leaves grants unchanged. A route-channel `Error`
from `paired_devices_read` is a refusal, not a snapshot; the retry warning names its
code. The daemon keeps the watch open, re-reads on every reopen after a close or lost
connection, and cancels the watch on shutdown. The pinned
[Callosum discovery samples](../crates/credentials-module/tests/fixtures/callosum/paired-devices/)
are from `paired-devices-vectors-v1.5`.

When any vault switch is on, the daemon prepares a missing `kem:vault-transfer:1` and
its exact announce `read` for `reserved:callosum` through the same path as
`ck auth transfer init`. It does not change the member-mapping gate or self member id.
`transfer_deliver` only lets B put a sealed key in A's queue. Sending a key and accepting
it on the other computer remain manual operator steps.

`ck auth member list` shows each row's source. `ck auth member revoke` refuses a
switch row with `member_grant_sharing_switch` and directs the operator to
`ck callosum share <device> claustrum/vault off`; manual revocation would be undone
by the next snapshot. Operator rows remain manually revocable.

### Hub login lists

The home writes one authenticated, encrypted value per member to the
`vault-shared-logins` bucket (history 1, maximum value 256 KiB), at
`{home_box}.{member_box}`. Box ids are 32 lowercase hex digits. Each vault gets its
own box id from the bus and maps peer boxes using Callosum's announced machine ids,
joined to its current paired-computer snapshot by fingerprint and pairing id.
No pairing id is included in a hub value. A home publishes a snapshot only while
sharing is enabled and the member holds a current `remote_read` grant; the
projection includes only the logins those grants cover.

When the bus first names a hub or names a hub with a different id, the vault
records the id and queues all its login lists and its own signed activation
report for publication in the same store transaction. It publishes from local
state, not by copying values from the old hub. The publishers can replay the
stored values at the same generation or sequence and leave matching values in
place. A fresh seal or signature follows the existing rules for advancing those
counters. Seeing the same hub id again or using a bus that does not name its hub
does not queue a re-seed.

The outer JSON object is exactly `{v, enc_b64, ciphertext_b64, aad}`, with `v: 1`.
The seal uses RFC 9180 Auth mode and the suite in §13, with the home's active
`kem:vault-transfer:1` as sender and the member's announced `vault_transfer_x25519`
as recipient. HPKE `info` is UTF-8 `cortexkit/claustrum/hub-logins/v1`. The base64
fields use the strict, padded standard alphabet. The `aad` value is a JSON **string**
containing these fields in order: `home`, `member`, `home_box`, `member_box`,
`generation`, `sender_key_id`, `recipient_key_id`. Authenticate its exact UTF-8
bytes, never reserialize. `home` and `member` are `fed-computer:` ids, and the key
ids derive from the raw 32-byte X25519 public keys. The member checks all identity,
box and key bindings against its local state and the KV key. `generation` is a
decimal JSON string, without sign or leading zero, in `1..=9223372036854775807`.
Compare it numerically (for example, with JavaScript `BigInt`).

The plaintext is exactly `{"kind":"snapshot","logins":[...]}` or `{"kind":"ended"}`.
The envelope, AAD and plaintext wrapper reject missing or duplicate fields. For a home with a
newer vault, a reader ignores unknown fields of the envelope and of a snapshot. It refuses
unknown fields of the AAD, an unknown `kind`, and an `ended` with any other member, because an
end removes copies. The hub-specific seal accepts at most 184320 bytes of plaintext and 1024
bytes of AAD; the public seal limits in §13 are unchanged. A duplicate login id
or a `corrupt` row rejects the entire snapshot without consuming the generation.
Each login row contains:

| Field | Meaning |
|---|---|
| `credential_id` | The login's id on the home. |
| `state` | `active` or `needs_reauth`. |
| `refresh_adapter` | The home's refresh adapter. |
| `identity` | The same identity object as the token reply, plus an optional `person_id` on a ChatGPT (`openai`) login whose home lists one. |
| `categories` | The home's category set. |
| `provider_ids` | The home's stored provider ids, sorted and deduplicated; always present, `[]` when unset. |
| `detected_plan` | The same detected-plan object as the token reply, or null. |
| `home_version` | The home's record version. |
| `condition` | When set, `{reason, since_ms, action_url?}`; otherwise omitted. The reporter is never sent. |
| `resource` | The exact stored server URL of a generic MCP login (`refresh_adapter` `mcp`). Omitted, never null, on every other row, including built-in MCP logins, whose URL each vault has in its catalog. Homes older than this field omit it. |
| `moved` | Only on a login that came from another vault: `[{from_box, move_id, sign_in_id}]`, one entry for each computer that [held it before](#moving-a-login-to-another-computer-federationlogin_move_) and still has a box id. `sign_in_id` is always present and the same in all entries. A computer that finds its own box id there [gives its old login up](#moving-a-login-to-another-computer-federationlogin_move_). One that has an automatic copy from another computer named there replaces it by this row, if `home_version` is higher than the version it knows. An entry that can't be read is ignored. |

A member keeps `resource` byte for byte, and only on an `mcp` row whose value passes the
same check as the URL of a local MCP sign-in: an absolute `https` URL, or `http` on a
loopback address, without user info, fragment, whitespace or backslash. Any other
`resource`, including `null` or a value that is not a string, is dropped without
rejecting the row. The member logs the login id once, never the value, because a URL can
name a workspace. A full snapshot is authoritative: a changed URL replaces the stored one
and an absent one clears it to not known. A URL change alone triggers a snapshot, like
the condition changes below.

A copy made before its vault could store the URL gains it without pairing or signing in
again. A home resends its list when it restarts, so updating the home is enough if the
member is already up to date. If the home was updated first, the member already accepted a
list whose URLs it ignored. Its store upgrade therefore marks every home for one more
application of the list the hub currently holds, at the generation already accepted and
under the same pairing, key and sharing checks as any other.

Members ignore unknown login-row fields. A row that a member can't read, for example with an
unknown `state`, costs only that row: an existing copy stays unchanged and no new one is made.
The member keeps the ids of these rows with the accepted generation. Once an updated member can
read one of them, it applies the list of that same generation again, so the home needn't send
a new one. Until then `ck doctor` names them (`login.shared_unread`). The row still needs a `credential_id`; without one the whole list
is refused. So a later version may add row fields and states, but whatever an earlier reader
must not ignore needs a new `kind`. A member keeps `identity.person_id` only on a
ChatGPT (`openai`) row whose value passes the local ChatGPT person-id validation; any
other `person_id` is dropped without rejecting the row. If `provider_ids` is absent, members keep
an existing copy's ids and seed an empty set for a new copy.
When present, the set replaces the ids of a `home_watch` copy in the same transaction
as its other metadata. Invalid provider-id syntax, duplicates, or a set exceeding
the existing per-credential cap reject only that row, retaining any existing copy;
other valid rows still apply. These updates move the member's `credential.list_scoped`
view and `auth.watch_scoped` view just as category changes do.

Condition changes, including a link-only replacement or removal, trigger a snapshot even
without a new home version. A member accepts a reason of 1–64 bytes drawn from
`[a-z0-9_]` (including unknown reasons without a link) and an integer `since_ms` in
`0..=2^53−1`. A link is allowed only for a known reason whose adapter admits the host,
and must pass the URL rules in §5b. `condition: null` and non-object values are malformed.
A malformed condition rejects only its row: the copy is retained unchanged, the rejection
log omits the link, and valid sibling rows apply.

A newly inserted copy stores the condition in the snapshot, even on an insert-only replay.
For an existing copy, a full snapshot applies the new condition or clears it when the key
is absent; an insert-only replay never changes it. The change commits with the usual
`remote_update` audit row. A failed read leaves the copy unchanged. After a restart
the copy's scoped and connectors projections read the locally stored condition without
asking the home.

Snapshots never change hand-added (`operator`) remote copies. The token reply used
by `ck auth remote add` does not carry provider ids, so a hand-added copy starts
without them and keeps its member-local set. Hand-added copies can forward condition
mutations but do not display a condition from the home. Converting a watched copy to
operator ownership removes its condition because it will not receive the home's clears.
A converted copy keeps the `resource` it had, but no longer follows a later change.

The member watches keys ending in `.{member_box}`. It normally applies only a
generation greater than the last it committed for that home. Restoration after
locally re-enabling sharing or after the store upgrade described above, and insertion of
previously blocked copies, may use the same generation: the member then reads the home's
current value from the hub directly instead of waiting for a new one. A valid newer
`ended` removes that home's automatic copies, never operator copies. A missing key, delete, purge, bucket reset,
hub outage, invalid value or failed open is not an `ended`. A snapshot itself grants
no access: every `federation.remote_token` is checked by the home under the current
pairing and grants.

A test-only sealed value and an independent Node verifier are in
[`crates/credentials-module/tests/fixtures/hub-wire-v1/`](../crates/credentials-module/tests/fixtures/hub-wire-v1/).

### Computer-local login sharing opt-out

`<config home>/cortexkit/claustrum.jsonc` can set `login_sharing` to `false` (default
`true`). This setting controls sharing of both model and connector OAuth sign-ins.
It is a local live setting, not a new wire operation. While off, no
`sharing_switch` grants or `home_watch` remote copies exist on that vault. The setting
and automatic-state removals commit in one transaction, with a `login_sharing_set`
audit row (actor `config:<path>`) and the existing per-removal audit rows. Reapplying
the current value writes nothing. Operator grants and records are preserved;
operator-granted `remote_token` and `secret_use` behavior is unchanged.

An off home publishes a sealed `ended` for its affected members. An off member
does not apply hub login lists. Turning sharing on rereads Callosum's current
switches and restores copies from the hub when the current binding is available.
Invalid input never enables sharing: startup is off; later invalid edits
retain the applied value. The vault declares `config.review` and opts into
`config.gate` when offered; consumer wire operations and replies are unchanged.
The separate `secrets_sync` setting does not affect login sharing.

### Channel identity and harness mapping

The canonical member id is `fed-computer:<fp>`, where `<fp>` is 32 lowercase hex characters
(the first 16 bytes of SHA-256 of the member's Noise static public key). The matching route
is `fed:<fp>:claustrum`. The vault's outbound client opens it as `reserved:claustrum`.
Callosum must derive the forwarded harness from the authenticated computer peer, not request
params. Both modules must be reserved in the supervisor configuration, and the supervisor must
pass the forwarded harness on unchanged from the authenticated opener. Member mapping relies on
all of this, and it is on unless somebody turned it off ([Switch defaults](#switch-defaults)).

On inbound `reserved:callosum` channels the live `federation.member_mapping` setting controls
this mapping:

| Harness | Gate off (release-1 behavior) | Gate on |
|---|---|---|
| exactly `callosum-self` | ordinary callosum grants | ordinary callosum grants |
| `fed-computer:<32 lowercase hex>` | refused principal | federation member channel |
| exactly `fed-phone:<32 lowercase hex>` or `fed-app:<32 lowercase hex>` | no principal; legacy bearer behavior | approver channel only if `secret.phone_mapping` is also on; otherwise refused |
| any other `fed-` harness, including sim/unknown or malformed hex | refused | refused |
| empty or any other harness | ordinary callosum grants | refused |

A harness starting `fed-` never inherits callosum's grants. Other principals' harnesses are
ignored; direct, enrolled and unattested callers cannot become members. Refused channels
answer uniform `not_found`. Only a federation member channel can invoke these operations:

| Method | Kind | Purpose |
|---|---|---|
| `federation.remote_token` | Query | Fetch an Auth-sealed access-token projection; callosum must not persist query replies. |
| `federation.report_auth_failure` | Mutate | Forward a version-checked 401/403 report to the home. |
| `federation.report_condition` | Mutate | Report a version-checked login condition to the home. |
| `federation.clear_condition` | Mutate | Clear a login condition at the home after a successful use. |
| `federation.transfer_deliver` | Mutate | Deliver an Auth-sealed static credential for operator acceptance. |
| `federation.secret_use` | Query | Forward a member vault's sender `secret.use` to the secret home; the release is Auth-sealed, so callosum must not persist query replies. |
| `federation.secret_targets` | Query | Forward a member vault's [`secret.targets`](#secrettargets) to the secret home; the reply holds addresses only. |
| `federation.secret_request_flow_approval` | Mutate | Record a member vault's flow consent request for a secret this vault holds. |
| `federation.secret_revoke_flow_grants` | Mutate | Revoke a member vault's flow grants for one flow install. |
| `federation.secret_grant_states` | Query | Report whether this computer serves the grants a member vault keeps copies of; writes nothing and holds no material. |

An unknown method on a mapped member or ordinary route answers classless
`unknown_method`. Refused channels still answer uniform `not_found` for every method. `handle` or
`enrollment_token` params are `invalid_params`, never resolved. Federation ops
on any non-federation channel (including `callosum-self`, a granted reserved module, or
any channel with the gate off) are `not_found`. `secret.home` is declared beside the
phone ops (§15) and is never on this allowlist: a member channel answers it `not_found`.

Handles and enrollment tokens are **vault-local bearer secrets**, not member identities.
With the gate off, release-1 bearer-scoped reads remain possible even on a refused `fed-`
principal; that rollback boundary does not apply the access-token projection. Do not send
handles or enrollment tokens to another vault.

The phone setting relies on Callosum deriving `fed-phone:` or `fed-app:` from the
authenticated peer on **every call**, never from request params. It is on unless somebody
turned it off ([Switch defaults](#switch-defaults)).
An unreadable member gate never enables approver mapping, even when the phone setting is on.

### Auth-mode HPKE and exact aad bytes

Both purposes use RFC 9180 Auth mode and the existing X25519/HKDF-SHA256/ChaCha20Poly1305
suite. Each vault uses its own `kem:vault-transfer:1` key; peer keys come only from
`callosum.peer_keys_read` for the role-fixed peer, never from a key or member supplied in
params. This key is not a transport key. `credential.open`/`seal` cannot use it. Its only
scoped grant is the announce `read` to `reserved:callosum` for `credential.public_key`;
handles cannot be minted and active-key mutation is protected.

| Purpose | `info` (UTF-8 bytes) | aad JSON fields, in serialization order |
|---|---|---|
| Token reply | `cortexkit/claustrum/remote-token/v1` | `credential_id`, `requester`, `home`, `nonce`, `recipient_key_id` |
| Transfer | `cortexkit/claustrum/transfer/v1` | `transfer_id`, `credential_id`, `sender`, `receiver`, `recipient_key_id` |
| Secret release | `cortexkit/claustrum/secret-release/v1` | `secret_name?` (omitted only for name-less `secret.use`), `requester`, `home`, `nonce`, `recipient_key_id`, `call_sha256` |

The requester (token, secret release) or sender (transfer) serializes the aad exactly once, as compact JSON
in the listed order, and transmits those bytes. `nonce` (fresh per fetch, per sender call for a secret release) and `transfer_id`
are 16 random bytes encoded as 32 lowercase hex characters. Members fill their own role
from their stored self id. Unknown or missing aad fields are refused. The peer validates
every field and authenticates the **received bytes**, never a rebuilt JSON object. A token
reply is opened only for the requested id and nonce; a transfer is opened only for the
attested sender, this receiver and its current key id. Cross-purpose, cross-id and replayed
nonce envelopes do not open. The plaintext limit is 64 KiB.

### `federation.remote_token`

Request: `{"method":"federation.remote_token","params":{"aad":"<exact JSON string>","min_ttl_ms":62500}}`.
`aad` is required; `min_ttl_ms` is an optional signed 64-bit integer in milliseconds.
After the current-pairing check succeeds, unknown params or malformed aad produce an
`invalid_params` Error frame, not a classified credential refusal; earlier pairing failures
take precedence. Success is `{"result":{"enc":"<standard base64>","ciphertext":"<standard base64>"}}`;
`enc` is the 32-byte encapsulation, and ciphertext is the Auth-sealed JSON plaintext below.
Refusal is `{"result":{"error":{"code":"…","class":"…","remedy_member":"…"}}}`,
with `remedy_member` omitted unless a member-specific remedy applies.

The home checks current pairing, strict aad, requester equality with the harness, its own
self id and active transfer key, `aad.home`, a current-pairing `remote_read` member grant,
local refreshable-record eligibility, and the requester's announced transfer key, in that
order. No grant, stale pairing, unknown/ungranted id, ineligible record and projection
refusal are indistinguishable `not_found`. An authorized `needs_reauth` record keeps
answering `needs_reauth` on subsequent reads, rather than degrading to `not_found`.

Grant admission pins the local row lifetime for eligibility, refresh reads and forwarded
stale-report updates. Removing and re-creating the id before one of those steps answers the
same `not_found` as an unknown credential; the admitted call cannot follow the replacement.

After the normal local get/refresh the home requires a nonempty `oauth.access_token`
equal to `payload` and unequal to every nonempty refresh component (including packed-token
segments, client secret and Meta session identity/refresh tokens). It then audits issuance
before sealing. The opened reply contains only:

| Field | Meaning |
|---|---|
| `payload` | Access token, never a refresh component. |
| `expires_in_ms` | Optional remaining lifetime on the home clock at seal time; absent for no expiry. |
| `recheck_in_ms` | Optional time until a stale-marked refresh deferred by the 60 s cooldown can run. |
| `record_version` | Home material version. |
| `project_id`, `account_id` | Optional local-get projections (including Antigravity project and token-derived account). |
| `identity` | Stored inventory identity: optional `account_id`, `email`, `org_name`; distinct from the get projection. |
| `categories` | Home categories, used only to seed remote add. |
| `refresh_adapter` | Required non-null adapter-name string, registered in the receiving vault's adapter registry. |
| `detected_plan` | Optional object `{tier, raw, observed_at_ms}`; tier/raw may be null. |

Long-lived Claude logins remain eligible for `federation.remote_token`. The home sends
their real remaining lifetime in `expires_in_ms` and omits `recheck_in_ms`: no refresh is
awaiting the cooldown. The ordinary member cache cap still applies even when the token
has months left. At the cap a member must fetch again and cannot fall back to the old
token if the home refuses or cannot be reached.

B validates payload, identity, detected tier and its own adapter registry before applying
anything. Its ordinary `get_scoped` reply echoes `credential_id`, uses local get fields
(including `expires_at_ms`, `project_id`, `account_id`, `email`, `org_name`) and never exposes
the sealed envelope to an application. Inventory rows retain local shapes: kind `oauth`,
home version/identity/adapter and derived `auth_method`, with B-owned categories, provider
ids and operator tier. No capability handle is available for a remote id.

B forwards caller `min_ttl_ms` (negative or absent means zero) plus 62,500 ms, saturating at
`i64::MAX`. A cached token must have conservative lifetime
`expires_in_ms - 60,000 - time_elapsed_on_B_since_fetch_start` positive and at least the
caller's demand. The time origin is fetch-task start, before setup, peer-key lookup and
request transmission; using that earlier origin errs on the side of shorter validity.
Cache residence is at most 300 s from that origin, shortened by
`recheck_in_ms` when present. There is no cross-machine wall-clock comparison; consumer
`expires_at_ms` is B's wall clock at that origin plus `expires_in_ms`. A fresh but insufficient
reply is `ttl_unsatisfiable` without another question to the home. Reads at the same time share
one question only when they forward the same `min_ttl_ms`, so a lifetime that the home can't
give is refused to the reads that asked for it and to no other. A still-servable cached
token works during a partition; no-expiry tokens are still bounded by the 300 s residence cap.

Both limits count real time, also while B's computer sleeps. B measures the elapsed time on its
own wall clock and on its own running time, which stands still during sleep on Linux and
macOS, and takes the longer one. When the two differ by more than 5 s, the computer slept or a
person set its clock, forward or back. Then B drops the cached token and asks the home again
at the next read, so `expires_at_ms` fits the clock as it is now. If the home can't be reached
then, the read is refused, although the old token might still work. A read that was waiting for
the home at that moment is answered `home_unreachable`, and a token that came in for it changes
nothing on B: not its cache, and not the login's state in lists and status. A read that begins
after that moment asks the home itself. Small corrections of the clock change nothing. If the
clock was set back by about as long as the computer slept, B can't notice it.

B's forwarded read, failure report and condition call each have a 2.5 s budget. It starts once
B has admitted the call and covers everything after that: opening the route, the wait for the
home (also when another read has already asked), the lookups of B's own copy, and the wait
until B has stored a report. If the time ends during that last wait, the caller is answered
`home_unreachable` (`transient`). B stores the report all the same, but doesn't send it to the
home. B's own diagnostic row (`ck auth events`) then has the detail `stored_not_sent` instead of
`forwarded_to_home`. The home has 1.5 s including lookups/refresh. A timed-out refresh
continues detached and persists rotated material; the next read can use it. Route
failure/deadline drops the binding so the next call can reconnect. Outbound admin work shares
one 10 s budget per op.

**A repeated token question.** When the home answers `federation.remote_token` with the
refusal `home_unavailable`, B sends the same request (same `aad` bytes) once more after
100 ms, inside the budget it already has. A home whose provider needed a little longer than
1.5 s has stored the new token by then. If the second question gets no answer in time, B's
result is the first answer, `home_unavailable`. A read whose own time ends before that result
is stored hears `home_unavailable`, too, once the home has given that first answer. B never
repeats a token question after anything else: another refusal, an Error frame, a route failure
or a missing answer. Both questions are one fetch: one `last_fetch_outcome`, at most one
diagnostic row, and one result for every read that joined it. `ck auth remote add` repeats its
question the same way. Forwarded reports are never repeated.

**Early renewal at the home.** After the home has answered `federation.remote_token` with a
token that has less than 22 minutes left, it renews the login in the background, so B's next
question finds the new token stored. It does so only once the token has used up an eighth of
its life, and not in the first minute after it was stored. So the logins of a provider with
short-lived tokens aren't renewed at every question, however many computers ask: at most eight
times in the life of one token. A consumer on B then doesn't wait for the provider, except
perhaps at its first read, if all of this holds:

- the consumer reads at least every 5 minutes;
- it asks for a `min_ttl_ms` of at most 600 s, and the provider's tokens live 25 minutes or
  longer; or of at most 120 s, and they live 15 minutes or longer;
- the home can be reached, each early renewal succeeds, and it ends before the next question;
- nobody reports the token as refused.

B's cache is why the home starts so early. A read just before the cached token is 5 minutes
old is still served from the cache, so B's questions can be up to 10 minutes apart, and each
asks for 62.5 s more than the consumer's `min_ttl_ms`. For a consumer that wants 600 s, the
token it gets must therefore have 600 + 62.5 + 600 = 1262.5 s left. For tokens that live
shorter than the list says the home does the same, but some reads still wait.

The answer never waits for an early renewal, and a failure doesn't change the answer that was
already given. What comes after a failure depends on what the provider's adapter in the home
makes of it:

- If the provider can't be reached, or the adapter takes the answer for a passing failure, the
  stored token stays in service, and a later question starts another try.
- If the adapter takes the answer for the end of the login, or if the home can't save the new
  token, the login needs a new sign-in from that moment, up to 22 minutes before its old token
  would have ended. Such an answer is, for example, `invalid_grant` or a missing subscription.
  For an MCP server it is also a success without usable tokens, because the old refresh token
  may be used up. The home answers the next question with `needs_reauth`. B serves the token
  it has in its cache until that runs out, at most 5 minutes, and then passes on
  `needs_reauth` with the home as `remedy_member`.

The home starts no early renewal for a login it can't renew (a long-lived Claude login, for
example), or while one is already running for the login. The renewal uses
the login's ordinary lock and durable intent, so one refresh token is never sent twice at the
same time. While it runs, reads at the home and from other computers keep getting the old
token at once; only a read that itself needs a new token (`force_refresh`, a larger
`min_ttl_ms`, or a token reported as refused) waits for it and shares its result.
Some providers end the old access token at that moment. A consumer then sees a 401 and
reports it with the old `record_version`, which doesn't mark the new token.

### Remote verdicts and recovery

Refusals use the ordinary `result.error` body `{code, class}` with optional
`remedy_member` alongside them. It names the member requiring operator action, never free
text. An Error frame is transport/protocol failure, not a credential-state verdict (§1a).
Every fetch records `last_fetch_outcome`; only authoritative outcomes change list `state`
and status `last_error_code`:

| Outcome | B's error / class | Stored effect |
|---|---|---|
| home `not_found` | `not_found` / permanent | `needs_reauth` |
| home `needs_reauth` | `needs_reauth` / auth_required, `remedy_member` = home | `needs_reauth` |
| home `corrupt` | `corrupt` / permanent | `corrupt` |
| home `refresh_failed`, `vault_locked`, `store_error` | same / transient | outcome only |
| home `refresh_unsupported` | same / permanent | outcome only |
| home `ttl_unsatisfiable` | same / context_overflow | outcome only |
| home setup absent or requester self id/key mismatched | `remote_setup_incomplete` / permanent, `remedy_member` = home or requester respectively | `needs_reauth` |
| home pairing lookup failed, refresh budget spent, or home Error frame | `home_unavailable` / transient | outcome only |
| unreachable, deadline, partition, retry-safe or outcome-unknown callosum failure | `home_unreachable` / transient | outcome only |
| permanent callosum failure | `federation_setup_invalid` / permanent | outcome only |
| B cannot open reply (aad/key/info mismatch) | `remote_seal_invalid` / permanent | `needs_reauth` |
| opened reply fails validation | `remote_reply_invalid` / permanent | outcome only; one diagnostic; stored home fields and cache unchanged |
| B lacks self id or active transfer key | `transfer_key_missing` / permanent, `remedy_member` = B when its self id is known (otherwise omitted) | outcome only |
| B lacks home's announced key | `remote_setup_incomplete` / permanent, `remedy_member` = home | outcome only |

B, and also the home for the requester's key and pairing, takes only an answer of Connected
Devices for "none". A refusal counts as one only with `fed_not_authorized` or
`fed_bad_request`; every other refusal code, also an unknown one, means that nobody could look,
and is transient (`home_unreachable` at B, `home_unavailable` at the home). If the list from
B's `callosum.peer_keys_watch` has no key for the home, B asks `callosum.peer_keys_read` once
before it refuses. That answer serves all reads for up to 60 seconds, or until the watch sends
a new list.

Success stores `active`, clears the home error and updates home-owned fields. Non-active
authoritative outcomes drop the cache; transient failures and invalid replies do not undo
a prior home verdict. Categories, provider ids and operator tiers remain B-owned after add.
A remove/re-add starts a new incarnation; delayed replies from the old home cannot apply.

Remote `credential.status` adds `remote_home` and `last_fetch_outcome`. `record_version`
is the last observed home version; `ready` is true only for `active` when B is not fenced;
`last_error_code` is the last authoritative home error, surviving partitions and restarts;
`stale_pending` reflects B's durable reported-version mark. Status and list/watch make no
home call. **Poll `get_scoped` to observe a home repair**, not status. Reads while the home
is still `needs_reauth` fail fast without upstream refresh. The first successful read
restores active/ready. A home re-create may reset the version downward; treat it as a reset.

**Client reach:** remote status is reachable through the Rust client's `status_scoped`
only for a reserved principal. The Rust client sends no enrollment token. The TS client's
`statusCredential` accepts only a handle and remote ids have none: TS and enrolled consumers
have no remote status API in this release and recover by polling `get_scoped`. Existing
client decoders accept optional remote additions; neither client promises to expose them all.
The Rust resolver's structured error keeps the class-derived `code()` (for example
`credential_permanent`) and includes the wire refusal code in its safe display message;
the TS error's `code` is the wire code. Neither currently exposes `remedy_member` as a typed field.

### Forwarded reports

Request: `{"method":"federation.report_auth_failure","params":{"credential_id":"oauth:anthropic:fixture","record_version":1,"provider_status":401,"reporter_source":"direct"}}`.
The id is a string, version an unsigned integer, status a 16-bit unsigned integer;
`reporter_source` is an optional string using the ordinary report vocabulary (§5).
Success is `{"result":{"accepted":true}}`; home refusal is
`{"result":{"accepted":false,"error":{"code":"…","class":"…"}}}`.
After the current-pairing check succeeds, malformed/unknown params produce an
`invalid_params` Error frame; earlier pairing refusals take precedence.

B accepts only 401/403, evicts a matching-version cache entry (never a newer version),
bumps its flight generation and durably records the largest reported version **before**
forwarding. The home rechecks pairing/grant/eligibility and refuses any other status with
`report_status_not_credential_death` / permanent, without marking stale or refreshing.

| Forward outcome | Consumer result |
|---|---|
| home accepted | success |
| home `not_found` | `not_found` / permanent |
| permanent callosum class | `federation_setup_invalid` / permanent |
| retry-safe/outcome-unknown transport, unreachable or deadline | `home_unreachable` / transient |

A same-version token returned during the per-credential 60 s refresh cooldown carries
`recheck_in_ms`; B keeps `stale_pending` and refetches when it elapses, without a second
report. An applied success above the reported version, one without `recheck_in_ms`, a home
re-create or an authoritative non-success clears the mark. Transient outcomes leave it.

### Forwarded login conditions

`federation.report_condition` takes `{credential_id, record_version, reason,
provider_status, action_url?}`; `federation.clear_condition` takes
`{credential_id, record_version}`. They return the same `accepted` and `cleared`
replies as in §5b. After the current-pairing check, malformed or unknown params
give an `invalid_params` Error frame. No enrollment token or principal is forwarded.

On a shared copy the member checks scoped Read authorization. For a report it also
checks the adapter, reason, status and link against the copy; a clear makes no such
checks. Just before sending either mutation it re-reads the copy. An absent copy or a
different incarnation or home gives `not_found` and nothing is sent. Once admitted,
the request goes only to that captured home, even if the copy changes during connection
setup. The member makes one exchange and never retries after a lost reply.

The home checks the current pairing, the member's `remote_read` grant and the transfer-key
fence. Reports repeat checks 2–6 on the home login in one transaction; clears check the
incarnation and record version, not the serving state or adapter. The authenticated
member is the reporter, audit actor and diagnostic principal at the home. The forward
writes no condition audit row or diagnostic at the member, and leaves its token cache,
fetch generation and reported version unchanged.

The member passes the home's success boolean and the `not_found`,
`condition_not_admitted`, `condition_status_refused` and `condition_link_refused`
refusals through (all `permanent`). Other home refusals and Error frames from the home,
including an older home's `unknown_method`, give `home_unavailable` (`transient`).
Connection loss or no reply gives `home_unreachable` (`transient`), with no replay.

### Forwarded Fonso secrets: `federation.secret_use`

Request: `{"method":"federation.secret_use","params":{"aad":"<exact JSON string>","sender":"aft","call":{… §15 `secret.use` params}}}`.
`sender` is one of `aft`, `cerebellum` or `basal` and names the local sender the asking
vault already admitted; `call` is that sender's `secret.use` params, except that a named
HTTP call's `target.query` is validated and removed before forwarding. The kind is Query:
callosum keeps no reply body, and the release in it is sealed. A Query call may
still write home state: the home commits the release receipt and its audit in the same
`fenced_write` transaction that consumes a `once` grant (or marks first release) and
writes the release audit, as `federation.remote_token` commits its issue audit.

The aad binds the release to one secret, one requester, one home, one nonce, one
announced key and one exact call. `nonce` is 16 random bytes in lower hex, one per sender
call: every transport retry of that call resends the same aad, and a new sender call gets
a new nonce. `call_sha256` is the lower-hex SHA-256 of the RFC 8785 encoding of
`{"sender","call"}` (keys sorted at every level, compact JSON, exact-range integers
only). `secret_name` is omitted only when `secret.use` omits `name`; named calls keep
the existing AAD bytes unchanged. The home selects a Basic sign-in secret for a
name-less call, with `call_sha256` binding its unchanged target and scope. Presence
must agree exactly: a named call without `secret_name`, or a name-less call with
`secret_name`, is refused `not_found`. Null is not omission. The asking computer
opens a sealed reply over the exact AAD bytes it sent; any changed AAD refuses the
reply as `remote_seal_invalid`.

Parsing is strict as for the token aad: unknown, duplicate or other missing fields, or
a field that is not well formed (`secret_name` empty, a member id that is not
`fed-computer:<32 lowercase hex>`, a `nonce` that is not 32 lowercase hex, an empty
`recipient_key_id`, a `call_sha256` that is not 64 lowercase hex), refuses the call. After
the pairing and `secret_use` member-grant checks succeed, malformed params or aad produce
an `invalid_params` Error frame; earlier pairing and grant refusals take precedence.

The home runs its checks in order and stops at the first refusal:

1. Home role: only a vault whose secret home is `self` serves forwarded secret ops. A
   single-role (setting unset) or remote-role vault answers `not_found` and writes nothing,
   so a misrouted call ends after one hop and is never re-forwarded.
2. The member's current pairing, then a selector-free `secret_use` member grant stored under
   that pairing. The grant is checked before anything is parsed, so a member without it
   cannot drive the grammar or binding checks below. Re-pairing voids the grant until it is
   made again.
3. Strict parse of the params, the aad and the sender.
4. The aad's `requester` equals the attested harness member; the home's self id and active
   transfer key are read; the aad's `home` equals that self id, its `call_sha256` equals the
   recomputed digest of the received params, and `call.name` equals its `secret_name`
   with the same presence on both sides. Only a name-less `secret.use` omits both.
5. The requester's announced transfer key matches the aad's `recipient_key_id`.
6. The sender's grammar, then the store's grant choice, release receipt and seal, all under
   the asking member. AFT and Cerebellum take the Fonso path with a required `ScopeStamp`;
   basal takes the flow path whose stamp must carry the flow attributes.

The reply is exactly one of: `{status: "sealed", enc, ciphertext}`, the §15
`approval_required` body (a v2 statement, never material), or a refusal body, whose
`not_found` never has the local call's `reason`. `enc` is
the 32-byte encapsulation and ciphertext the Auth-sealed plaintext below, both standard
base64. The plaintext is exactly the §15 `released` object `release()` builds: an API key
or username, password and optional TOTP. The home seals with Auth-mode HPKE
(`kem::seal_auth`) from its `kem:vault-transfer:1` key to the requester's announced X25519
key, info `cortexkit/claustrum/secret-release/v1`, over the received aad bytes. The asking
vault opens it only over the aad bytes it sent, passes the object to the local sender, and
never stores it. A reply sealed to another key, or over aad naming another requester,
home, nonce, secret name or `call_sha256`, does not open and releases nothing. Secret
material crosses computers only sealed in this reply: no recorded request or reply body
holds plaintext secret material, and no mutate reply holds sealed material either.

<!-- golden:federation.secret_use.aad -->
```json
"{\"secret_name\":\"key\",\"requester\":\"fed-computer:11111111111111111111111111111111\",\"home\":\"fed-computer:22222222222222222222222222222222\",\"nonce\":\"0123456789abcdef0123456789abcdef\",\"recipient_key_id\":\"0123456789abcdef\",\"call_sha256\":\"13cdb396de6f9079e66fd0591073f29052fba7a82c3e1a36eccc571bcd524d55\"}"
```

<!-- golden:federation.secret_use.request -->
```json
{"aad":"{\"secret_name\":\"key\",\"requester\":\"fed-computer:11111111111111111111111111111111\",\"home\":\"fed-computer:22222222222222222222222222222222\",\"nonce\":\"0123456789abcdef0123456789abcdef\",\"recipient_key_id\":\"0123456789abcdef\",\"call_sha256\":\"13cdb396de6f9079e66fd0591073f29052fba7a82c3e1a36eccc571bcd524d55\"}","sender":"aft","call":{"name":"key","coverage":"scope","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"scheme":"https","host":"x.test","port":443,"path":"/repos/a/issues/1"}}}
```

A retry with the same aad bytes is answered from the home's release receipt, not released
afresh. The receipt `(requester, nonce)` holds the aad SHA-256, the incarnation, the grant
kind and id, the sealed bytes and a 10-minute expiry. The home returns the stored bytes
unchanged, with no second consumption or audit, only while the receipt is unexpired, the
aad digest matches, the pairing, `secret_use` grant and announced-key checks still pass,
the secret's incarnation is unchanged, and the stored grant is still live (except the
`once` grant the receipt consumed). A same-nonce request the checks authoritatively deny
(expired receipt, other aad bytes including reordered JSON or another `recipient_key_id`,
unpaired member, missing or stale grant, changed incarnation, gone or expired grant) gets
`not_found` plus a refusal audit and never a fresh release. A check that cannot be
performed keeps its transient code and decides nothing: a callosum timeout or
`fed_not_ready` answers `home_unavailable`, and a store failure its mapped transient code.
Such a refusal writes no refusal audit, leaves the receipt untouched, and a later retry with
the same aad is judged afresh. Receipts survive restart and are swept after expiry; the
asking vault's retry deadline is shorter than the receipt lifetime, so a nonce is never
replayed after its sweep.

<!-- golden:federation.secret_use.result.sealed -->
```json
{"status":"sealed","enc":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","ciphertext":"AA=="}
```

The `enc` and `ciphertext` above are placeholders: a real seal is randomized, so the
contract pins the key set, and the vault's tests seal and open with the real encoders over
the golden aad bytes. `secret_contract_tests.rs` (`federation_secret_use_goldens_match_the_real_encoders`)
pins the request key set, checks the golden call equals the §15 `use.request.api_key`
golden, re-serializes the aad field order with the real field order, recomputes
`call_sha256` with the real digest, and round-trips a seal over the golden aad bytes.

`approval_required` answers an otherwise eligible request with no matching approved grant,
as locally, with a v2 statement naming the asking computer (§15):

<!-- golden:federation.secret_use.result.approval_required -->
```json
{"status":"approval_required","request_id":"01HF7YAT000000000000000001","statement_b64url":"eyJhZ2VudF9pZCI6ImFnZW50LUEiLCJhc2tpbmdfbWVtYmVyX2lkIjoiZmVkLWNvbXB1dGVyOjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwiY292ZXJhZ2UiOiJzY29wZSIsImR1cmF0aW9ucyI6WyJvbmNlIiwiaG91ciIsInNlc3Npb24iLCJwZXJtYW5lbnQiXSwibWVtYmVyX2lkIjoiZmVkLWNvbXB1dGVyOjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyIiwicmVxdWVzdF9leHBpcmVzX2F0X21zIjoxNzAwMDAwNjAwMDAwLCJyZXF1ZXN0X2lkIjoiMDFIRjdZQVQwMDAwMDAwMDAwMDAwMDAwMDEiLCJzY29wZSI6eyJlcG9jaCI6Nywia2luZCI6ImhlYWQiLCJvd25lciI6InJlc2VydmVkOnByZWZyb250YWwtY29yZSIsInJlZiI6IkgifSwic2VjcmV0Ijp7ImluY2FybmF0aW9uIjoiMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAxNDkiLCJraW5kIjoiYWdlbnRfYXBpX2tleSIsIm5hbWUiOiJrZXkifSwidXNlIjp7Imhvc3QiOiJ4LnRlc3QiLCJsb2NhdGlvbiI6ImhlYWRlcjpYLUFwaS1LZXkiLCJwYXRoX3ByZWZpeCI6Ii9yZXBvcy9hIn0sInYiOiJjay1zZWNyZXQtdXNlLXN0YXRlbWVudC92MiJ9","expires_at_ms":1700000600000}
```

### Forwarded flow consent: `federation.secret_request_flow_approval` and `federation.secret_revoke_flow_grants`

Both carry the §15 params unchanged and answer the §15 reply (never material). They carry
no `sender`, no stamp and no `call`: they are basal's by op name. Everything they create
or remove belongs to the asking member only: the pending request records the asker, the
approval grants that computer's flow only, and a revoke leaves the home's and another
member's grants for that flow identity in place. The home role, pairing and `secret_use`
member-grant checks run before the params are parsed, as for `federation.secret_use`.

<!-- golden:federation.secret_request_flow_approval.request -->
```json
{"name":"key","flow":{"flow_id":"daily-fetch","version":7,"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","install_id":"install-A"},"target":{"scheme":"https","host":"x.test","port":443,"path":"/repos/a/issues/1"},"methods":["GET"]}
```

<!-- golden:federation.secret_request_flow_approval.result -->
```json
{"status":"approval_required","request_id":"01HF7YAT000000000000000001","statement_b64url":"eyJhc2tpbmdfbWVtYmVyX2lkIjoiZmVkLWNvbXB1dGVyOjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwiZHVyYXRpb25zIjpbInZlcnNpb24iXSwiZmxvdyI6eyJjb2RlX2hhc2giOiIwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIiwiZmxvd19pZCI6ImRhaWx5LWZldGNoIiwiaW5zdGFsbF9pZCI6Imluc3RhbGwtQSIsInZlcnNpb24iOjd9LCJtZW1iZXJfaWQiOiJmZWQtY29tcHV0ZXI6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIiLCJyZXF1ZXN0X2V4cGlyZXNfYXRfbXMiOjE3MDAwMDA2MDAwMDAsInJlcXVlc3RfaWQiOiIwMUhGN1lBVDAwMDAwMDAwMDAwMDAwMDAwMSIsInNlY3JldCI6eyJpbmNhcm5hdGlvbiI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMTQ5Iiwia2luZCI6ImFnZW50X2FwaV9rZXkiLCJuYW1lIjoia2V5In0sInVzZSI6eyJob3N0IjoieC50ZXN0IiwibG9jYXRpb24iOiJoZWFkZXI6WC1BcGktS2V5IiwibWV0aG9kcyI6WyJHRVQiXSwicGF0aF9wcmVmaXgiOiIvcmVwb3MvYSJ9LCJ2IjoiY2stc2VjcmV0LWZsb3ctc3RhdGVtZW50L3YyIn0","expires_at_ms":1700000600000}
```

<!-- golden:federation.secret_revoke_flow_grants.request -->
```json
{"flow_install_id":"install-A","flow_version":7}
```

<!-- golden:federation.secret_revoke_flow_grants.result -->
```json
{"status":"revoked","grants":1}
```

The flow federation goldens equal the §15 goldens field for field: the request goldens
carry the same bytes as `request_flow_approval.request.api_key` and
`revoke_flow_grants.request`, and the result goldens the same key sets as
`request_flow_approval.result` and `revoke_flow_grants.result`. `secret_contract_tests.rs`
(`federation_flow_goldens_are_the_unchanged_secret_shapes`) checks the equalities and that
the approval result's statement decodes to the §15 `statement.flow.v2` golden.

### Grant states: `federation.secret_grant_states`

A vault that uses fleet permissions keeps inert copies of the secret grants that serve on
other computers, for its Secrets page. It advertises `fleet-guard-others/v1`, which asks
Connected Devices to deliver grants and revokes with issuer `claustrum` that name only
other computers, with the usual `fleet.record_deliver`. They come after this computer's own
records and after `fleet.records_caught_up`, once for each start of the vault, and again
after a resync. The vault answers `{}`, never lists them in `fleet.records_held` and never
reports a result for them. It asks each copy's computer whether that
computer serves the exact record.

Request `{records: [{grant_id, record_digest}]}`: 1 to 256 entries
(`MAX_GRANT_STATE_RECORDS`), each a 32-lowercase-hex record id and a 64-lowercase-hex
record digest, no pair repeated and no other member. Anything else answers
`invalid_params`. Reply `{states: [{grant_id, record_digest, state, sync?, local?}]}`, one
entry per requested record in request order. `state` is `live` when the answering vault
has an accepted grant with exactly that id and digest that lists only its own computer
and serves, `held` when it holds such a grant without serving it (the secret changed
incarnation or destination, or a removal started there), and `absent` otherwise. A
`live` or `held` entry also carries the answering vault's `sync` member for the grant's
secret name (the `secret.list` shape) when the name is synced there, or `local: true`
when it is that vault's own unsynced secret. Nothing is written.

Admission takes no member grant. Any `fed-computer:` member on a current pairing may ask;
anyone else, and a member that isn't paired now, gets the uniform `not_found` before the
params are read. Every paired vault in the fleet already receives these records and can
read the sync items on the hub, and the answer covers only records in the answering
vault's current fleet that list exactly its own computer, so it discloses nothing the
asker's copies don't already hold. A vault without this op (an older build) answers
`not_found`, and the asker lists its copies `unconfirmed`.

```json
{"records":[{"grant_id":"01010101010101010101010101010101","record_digest":"0aaca0a882bd40109c1a7c5be4a7b9ebd0b692f16839795dc7bd49e6a31e6b90"},{"grant_id":"63636363636363636363636363636363","record_digest":"abababababababababababababababababababababababababababababababab"}]}
```

```json
{"states":[{"grant_id":"01010101010101010101010101010101","record_digest":"0aaca0a882bd40109c1a7c5be4a7b9ebd0b692f16839795dc7bd49e6a31e6b90","state":"live","local":true},{"grant_id":"63636363636363636363636363636363","record_digest":"abababababababababababababababababababababababababababababababab","state":"absent"}]}
```

The asking vault calls this op only while it lists the Secrets page (`secret.list`) in
fleet mode. It asks each paired computer it holds copies for whose last report is older
than five minutes, and about a removed copy on every listing until its computer reports
`absent`, in parallel, and waits at most 2 seconds in total
(`GRANT_STATE_WAIT_LIMIT_MS`). A later answer is kept for the next listing. Reports live
in daemon memory only, per (computer, record id, digest), and are dropped with the copy;
after a restart copies list `unconfirmed` until a refresh answers. On the phone route
this wait is not taken from the phone op's own admission budget.

Only while a listed inert copy awaits removal, the vault also checks whether Connected
Devices advertises `fleet-record-status-guards/v1` in its live catalog capabilities. If
so, it reads `callosum.fleet_record_status` for those grant ids and digests, in batches
of at most 64. This is a unary lookup alongside the direct refresh, within the same
2-second listing budget. It does not poll, watch, or cache the relayed results.

### Transfers: delivery, body v1 and sender action

Request: `{"method":"federation.transfer_deliver","params":{"enc":"<standard base64>","ciphertext":"<standard base64>","aad":"<exact JSON string>"}}`.
All three string fields are required; no extra params or outer transfer id are allowed.
Success is `{"result":{"state":"pending"}}`, `accepted` or `rejected`. Errors use
`{"result":{"error":{"code":"…","class":"…"}}}` with optional `remedy_member`;
After pairing and grant checks succeed, malformed envelope fields produce an
`invalid_params` Error frame without a class; those earlier refusals take precedence.
The version-1 sealed plaintext
has this complete closed schema (including closed nested identity/plan objects):

| Field | Type / encoding |
|---|---|
| `version` | JSON integer, exactly `1`. |
| `credential_id` | Valid nonempty store id string equal to aad's id. |
| `kind` | Snake-case kind string: eligible values `api_key`, `dsn`, `cookie`, `opaque`. |
| `payload` | Nonempty bytes encoded as standard base64. |
| `categories` | Array of validated category strings. |
| `identity` | Object with optional string `account_id`, `email`, `org_name`. |
| `provider_ids` | Array of validated provider-id strings. |
| `detected_plan` | Object `{tier, raw, observed_at_ms}` or null; tier/raw optional nullable strings, observation time signed integer milliseconds. |
| `expires_at_ms` | Signed integer milliseconds or null; must be null/absent for Cookie. |

Only `ApiKey`, `Dsn`, `Cookie` and `Opaque` records with neither OAuth data nor adapter are
eligible. A Cookie with `expires_at_ms` is refused. OAuth (rotating or not), signing/KEM
keys, handles and remote records cannot be transferred. Unknown body fields are refused;
identity, id, tier, categories and provider ids are validated at delivery **and** accept.

The sender fixes one transfer id and one envelope. Its outgoing row and `transfer_out`
audit commit atomically **before** delivery. Resume resends identical bytes, never re-seals
and never writes a second outgoing audit. The receiver first checks current pairing and
`transfer_deliver` grant, then deduplicates by (attested sender, SHA-256(`enc || ciphertext`))
before opening or checking ciphertext-size and queue bounds (the aad-size cap is checked
first). Identical bytes return their stored state even after key
replacement, expiry or a full queue. Grant revocation still refuses a resend. New transfers
are limited to 8 pending per sender and 64 total. The authenticated `aad.transfer_id` is the
only transfer id; no separate outer id is accepted. A different body under the same sender
and id is `transfer_conflict`.

| Delivery result | Sender action |
|---|---|
| `{state:"pending"}` | Keep outgoing row; operator accepts/rejects on receiver, then resume. |
| `{state:"accepted"}` or `{state:"rejected"}` | Delete outgoing row. |
| `transfer_queue_full`, `callosum_unavailable`, `home_unavailable`, `home_unreachable` / transient, or a generic home Error frame | Keep row; resume identical envelope. Permanent callosum Error frames map to `federation_setup_invalid` below. |
| `transfer_expired` / permanent | Delete row. |
| `remote_seal_invalid`, `transfer_conflict`, `transfer_too_large`, `transfer_body_invalid`, `federation_setup_invalid`, `not_found` / permanent | Delete row; repair setup or run a fresh send if appropriate. |
| Any other refusal code, including `remote_setup_incomplete` or `store_error` | Keep row for identical resume; only the terminal codes above delete it, not a permanent class by itself. |

The sender also discards outgoing rows at 7 days. Unaccepted pending bodies expire at
7 days, while accepted/rejected/expired ids and hashes remain for dedup. Delivery creates
no credential. Accept requires `--from` because transfer ids are unique per sender;
it reopens against the stored sender's currently announced key, then commits record,
body categories (not catalog defaults), provider ids, accepted marker and `transfer_in`
in one transaction. Receiver assigns version, state and source `transfer`. Key-lookup
failure keeps pending with no rejection audit; a confirmed opening failure rejects it.
Replacing a damaged non-active transfer key rejects pending envelopes and abandons outgoing
envelopes; active replacement is protected. Deleting a credential, or giving it another value,
abandons its outgoing envelopes in the same transaction, also when the change comes by sync;
saving the same value again doesn't. Abandoned resume sends nothing: use a fresh id.

### Moving a login to another computer: `federation.login_move_*`

A person can let another of their computers renew a login from now on, and later move it
back the same way. The provider ends a login for good when two vaults use its renewal
token, so one rule stands above the rest: **at every moment at most one vault may renew
a login**. The **old home** gives the login away and the **new home** takes it.

A login that no vault can renew moves the same way: a one-year Claude token, Devin,
DigitalOcean, or an MCP server that gives no renewal token. The new home then has the token
itself, so the login works there while the old home is off. It stores the end date with the
login, warns before it and asks for the new sign-in; the old home doesn't any more. In the
rest of this section, "may renew" says nothing about such a login.

| Step | Old home | New home |
|---|---|---|
| 1 | Asks `login_move_ready`. | Checks and answers. Nothing is stored. |
| 2 | Takes the login's renewal lock, so a running renewal ends first, and records the move. From here on it never renews this login. A renewal whose result is unknown is refused with `needs_reauth`, and so is a login without renewal that is over: its end has passed (for Claude, only a reported refusal counts). | |
| 3 | Sends the sealed login with `login_move_take`. | |
| 4 | | In one transaction, replaces its copy by the login. From here on it may renew. Answers `taken`. |
| 5 | In one transaction, replaces its login by a copy whose home is the new one. | Publishes its new [login list](#hub-login-lists). |

Without an answer the old home asks again, after pauses that grow from 1 to 60 seconds,
also after a restart. It never decides alone that a delivery didn't arrive. Of the
refusals of Connected Devices, only `fed_busy`, `fed_not_exposed`, `fed_not_ready`,
`fed_unknown_module` and `fed_target_unavailable` prove that a call didn't run. After any
other one it may have run.

| Method | Kind | Params | Result |
|---|---|---|---|
| `federation.login_move_ready` | query | `{credential_id, refresh_adapter}` | `{ready: true}` |
| `federation.login_move_take` | mutate | `{enc, ciphertext, aad}`, each a string, the first two standard base64 | `{state: "taken"}` |
| `federation.login_move_cancel` | mutate | `{move_id}` | `{state: "cancelled"}` or `{state: "taken"}` |

All params are closed objects. The three methods belong to the same Connected Devices
share as the other vault methods, and need the caller's current pairing and its
`transfer_deliver` grant, which the sharing switch gives. Without them each answers
`not_found/permanent`, whatever the login's state.

**The new home takes a login only** in place of an automatic copy that it has from exactly
this caller under the current pairing. It must know the refresh adapter and have a transfer
key, and its own sharing must let the old home read the login afterwards.

**`login_move_take`** is sealed like a [transfer](#transfers-delivery-body-v1-and-sender-action),
to the new home's announced key, with the HPKE `info` `cortexkit/claustrum/login-move/v1`.
`aad` is a JSON string of `{move_id, credential_id, sender, receiver, recipient_key_id}`,
`move_id` being 32 lowercase hex digits. The plaintext is a closed object:

| Field | Meaning |
|---|---|
| `v` | `1`. Any other value is `login_move_body_invalid`. |
| `version` | The record version that leaves. The new home stores the next one. |
| `sign_in_id` | The name of the sign-in, 32 lowercase hex digits. |
| `record` | The whole stored record with its tokens. |
| `categories`, `provider_ids`, `plan?`, `signed_in_at_ms?` | What the vault stores next to the record. |
| `token_refused?` | `true` when a program reported the access token as refused. The new home then renews it before it serves the login. It does the same without this member if a program of its own reported exactly this version, because that report may not have reached the old home. A login that can't be renewed asks for a new sign-in at its next read there. |
| `past_homes` | `[{member, move_id}]`, one entry for each vault that held the login before, the sender last; at most 32. |

The move id decides about a repeat, not the bytes: a second `take` of a taken move answers
`taken` and stores nothing. So the old home seals anew for each attempt, and either vault
may replace its key meanwhile.

**Cancel.** Before the first delivery the old home decides alone. Afterwards it asks. The new
home answers `taken`, or records the id as cancelled and refuses a later `take` of it with
`login_move_cancelled`. Without an answer the move stays open.

**While a login is on its way** the old home serves the access token it has until that ends,
to its own programs and to other computers. Then it answers `credential_moving/transient`.
A token that can't be renewed is served as at home, also for a forced read or a
`min_ttl_ms` that it can't fulfil, until it is over.
Replacing, removing, logging out, reactivating and relabelling the login, and minting a
handle for it, are refused with the same code. So are a person's edits to its plan or
start date and requests to clear a sign-in problem. Refresh the listing when the move
ends before offering these actions again. A new sign-in is allowed. It has a renewal
token of its own and ends the move on this side, so the two vaults then hold two different
sign-ins. A third computer that still asks the old home afterwards also gets
`credential_moving` until it has read the new home's list. So does a read or a report of a
refused token that was waiting when the login went on. `credential_moving` is never cached,
and a computer doesn't ask the home a second time for it, as it does after
`home_unavailable`.

The home renews a login early in the background when it has just served a token that ends
soon. It doesn't do that for a login that is on its way, and that isn't a failed renewal. A
move that starts during such a renewal waits for its end.

| Refusal | Class | Meaning |
|---|---|---|
| `not_found` | permanent | Not paired, or the switch for this computer is off. |
| `login_move_no_copy` | permanent | The new home has no automatic copy of this login from this caller. |
| `credential_id_is_local` | permanent | The new home has a login of its own under this id. |
| `login_move_sharing_off` | permanent | Its sharing leaves this login out, so the old home would lose it. |
| `refresh_unsupported` | permanent | It doesn't know the refresh adapter. |
| `remote_setup_incomplete` | permanent | It has no usable transfer key; `remedy_member` names the vault to repair. |
| `remote_seal_invalid` | permanent | The delivery doesn't open, or names other vaults or another key. The old home seals anew for the next attempt. |
| `login_move_body_invalid` | permanent | The opened login can't be used. |
| `login_move_cancelled` | permanent | This move was cancelled earlier. |
| `callosum_unavailable`, `store_error` | transient | A lookup or the store failed. |

A vault from before these methods never sees them: Connected Devices answers
`fed_not_exposed`, which the old home reports as `vault_update_needed`.

**A store that was put back.** A backup of the old home brings the old renewal token back. So
the new home names every earlier home on the login's row in its list (`moved`). A vault that
finds itself there turns its own login of that id into a copy when it is the same sign-in,
however often it has renewed it since. A new sign-in or a replacement by another renewal
token has another `sign_in_id` and is kept. So is a login whose move this store remembers as
ended with `moved` or `replaced`: it has come back since, and the list is older. A renewal in
the seconds before the vault reads the list can still end the login at the provider.
A login without renewal comes back from a backup with a token that works. Two vaults with
the same token do each other no harm. The restored vault uses it until it reads the list, and
then it has a copy, which needs the new home to be on.

**Two moves in quick succession.** When a login passes through B on its way from A to C, B's
list can be the same before and after, and then it isn't sent again. So other computers don't
wait for B to take the login off its list. A computer whose automatic copy comes from a home
that C's row names under `moved` replaces that copy by C's row, if the row's `home_version` is
higher than the version it knows. Each renewal and each move raises the version, so a list
from before the login went back to B changes nothing. Only a copy is replaced by a copy here,
so this never makes a second vault renew the login.

Recorded samples of the calls, their refusals, the desktop operation and the list rows are in
`crates/credentials-module/tests/vectors/login-move-v1/`. `callosum_unavailable` and
`store_error` aren't recorded.

### Callosum refusal classes and additional admin refusals

| Callosum class | Codes | Vault mapping |
|---|---|---|
| permanent | `fed_not_exposed`, `fed_unknown_module`, `fed_bad_call`, every `fed_payload_…` | `federation_setup_invalid` / permanent; never retry unchanged |
| retry-safe | `fed_busy`, `fed_ledger_full`, `fed_target_unavailable`, `fed_internal` without `[effect:…]`, unknown provider | `home_unreachable` / transient |
| outcome-unknown | `fed_partition`, `fed_deadline`, `fed_shutdown`, any `[effect:…]` suffix | `home_unreachable` / transient; transfer dedup makes identical retry safe |

The effect suffix takes precedence. The 90 s callosum reconnect grace does not extend the
vault's shorter deadlines. Token queries and version-gated reports are safe under uncertain
outcomes; transfers rely on durable dedup.

The permanent-code mapping also applies to channel-zero Error frames, whether refusing
`route.open` or a correlated delivery request. A transfer send or resume deletes its outgoing
row on that `federation_setup_invalid` result, just as for a routed permanent refusal.

At Careful and Locked, `admin.transfer_send` asks with `operator.confirm` before it seals
anything: `Give <computer> its own copy of <credential-id>?`. `admin.transfer_resume` doesn't
ask again.

`invalid_params` is a protocol Error-frame code with no credential class, including for
malformed federation params/member/aad and forbidden bearers. Master-key admin helpers
can also return `invalid_params` / permanent in their separate admin refusal body; that
does not turn the protocol Error into a classified read verdict.
Purpose-bound ck-bus signing refusals likewise use a classless `invalid_params`
Error, as described in § 2.

| Additional refusal code | Class | Meaning |
|---|---|---|
| `transfer_key_reserved` | permanent | A forbidden grant or handle on a transfer-key id. |
| `bus_key_reserved` | permanent | A forbidden grant or bearer handle on any ck-bus signing-key generation. |
| `transfer_key_protected` | permanent | Mutation or replacement of an active transfer key. |
| `remote_record` | permanent | A handle or local-only action requested for a remote record. |
| `member_not_paired` | permanent | Member grant attempted without a current pairing. |
| `member_grant_sharing_switch` | permanent | The grant follows Callosum's vault-sharing switch; turn that switch off instead of manually revoking the row. |
| `callosum_unavailable` | transient | Required admin/transfer pairing or key lookup failed. |
| `federation_requires_daemon` | permanent | Outbound admin op attempted through the synchronous offline path; no write. |
| `transfer_body_invalid` | permanent | Ineligible or invalid transfer body. |
| `transfer_ineligible` | permanent | Send refused an ineligible kind/OAuth payload/adapter, a gateway credential, or a key marked "this computer only"; optional `reason` describes the eligibility failure (`gateway` for a gateway, `this_computer_only` for a marked key, also on resume). |
| `transfer_gone` | permanent | Resume names an outgoing row no longer stored. |
| `transfer_abandoned` | permanent | Resume names an envelope abandoned when its sender key was replaced, or when the credential in it was deleted on the sender or got another value, also by sync; send afresh. |
| `credential_exists` | permanent | Accept would replace an existing local id without `--replace`. |
| `credential_id_is_remote` | permanent | Accept would collide with a remote id; local/remote replacement is not implicit. |
| `kind_mismatch` | permanent | Accept replacement or transfer-key recovery would change the stored kind. |
| `transfer_replace_refused` | permanent | Accept cannot read the stored record or the stored record is not eligible for transfer. |
| `not_found` | permanent | `--replace` cannot overwrite a synced target name. No items are removed and the pending transfer is unchanged. |
| `transfer_too_large` | permanent | Body exceeds 64 KiB plaintext bound. |
| `transfer_queue_full` | transient | Receiver's pending queue bound reached. |
| `transfer_conflict` | permanent | Existing sender/id with a different body hash. |
| `transfer_expired` | permanent | Identical resend of an expired transfer. |

### Federation audit targets

The HMAC chain format is unchanged. `payload_hash` is SHA-256 of compact JSON with fields
in the following order; ids/incarnations are lowercase 32-hex, body hashes lowercase 64-hex,
versions JSON numbers, and reasons refusal codes.

| Audit op | Credential target | Actor | Hash object |
|---|---|---|---|
| `remote_issue` | id | member | `{credential_id, record_version}` |
| `transfer_out` / `transfer_in` | id | receiver / sender | `{transfer_id, body_hash}` |
| `transfer_reject` | id | sender on receiver, receiver on abandoned outgoing | `{transfer_id, reason}` |
| `login_move_out` | id | the operator | `{move_id, peer_member, version}` |
| `login_move_in` | id | the vault that gave it | `{move_id, peer_member, version}` |
| `login_moved` | id | the vault that holds it now | `{move_id, peer_member, version}` |
| `login_move_cancel` | id, or none on the vault that would have taken it | the operator, or the vault that asks | `{move_id, peer_member, version}`, version 0 if never seen |
| `member_grant_create` / `member_grant_revoke` (operator) | exact selector id, otherwise none | member | `{operation, selector_kind, selector, pairing_id}` |
| `member_grant_create` / `member_grant_revoke` (sharing switch) | exact selector id, otherwise none | vault | `{member_id, operation, selector_kind, selector, pairing_id, source}` (`source` is `sharing_switch`) |
| `remote_add` / `remote_remove` | id | home | `{incarnation}` |
| `federation_gate_set` | none | admin | `{value}` |
| `federation_self_set` | none | admin | `{member}` |
| `login_sharing_set` | none | config:&lt;path&gt; | applied boolean (`true` or `false`) |
| `declaration_seen` | `declaration\|<digest>` or `declaration\|none` | `reserved:<module>` | canonical `grants_json` bytes (compact array, tuple text-byte order, deduplicated); `payload_hash` is their lowercase-hex SHA-256 |
| `settings_refs_seen` | `settings_refs\|<generation>` | `reserved:<module>` | canonical `refs_json` bytes (compact array, bytewise sorted and deduplicated); `payload_hash` is their lowercase-hex SHA-256 |

Issuance dedup and audit commit before token release, keyed by member/id/version/encrypted
material digest, so retries/restarts add no row but a recreated id at version 1 is audited
again. Forwarded reports retain the existing `report_auth_failure` hash format and member
actor: every report adds diagnostics, at most the first state-changing report at a version
adds a chain row. B records only diagnostics for its forward.

### Vault item sync (v1)

This contract is for the `vault-synced-items` bucket, not `vault-shared-logins`.
It defines the sync format before deployment; it does not change `secret.use`,
`secret.home`, grants, approvals, or the phone deposit wire.

With member mapping, login sharing, and `secrets_sync` enabled, a vault publishes
its public key at `<own box>.key` and a sealed entry for each bound, listed
`vault`-share peer at `<writer box>.<recipient box>`. It reads and applies lists
only from such peers. The vault uses the applied `secrets_sync` value, defaulting
to `true` when absent. Config gate delivery resolves the fleet value and any
user override. The daemon treats `false` to `true` as a loosening; safety presets
do not set this switch.
Box ids are the daemons' machine ids, both 32 lowercase hex digits. Unlisted
peers get `ended`, not a list. A confirmed removal can receive `ended` at its
unclaimed former box using its last verified key; no write is made to a
reassigned box or without that verified target. `ended`, losing a binding, and
turning login sharing or `secrets_sync` off freeze the retained list; none means
the writer deleted its items. Turning `secrets_sync` off takes the existing pause
path: the writer sends `ended` to its peers and stops reading incoming item lists
and moving floors. Turning it back on resumes when the other prerequisites hold.
The item entry format and login-sharing wire behavior are unchanged.

#### Signed sync entries and key verification

Both kinds of hub value use the exact JSON wrapper
`{v, body, signature_b64, key_id}`, where `v` is the integer `1`, `body` is a
JSON **string**, and `key_id` is the **fleet signing** key id (first 8 bytes of
SHA-256 of the raw Ed25519 public key, as 16 lowercase hex digits). All base64
fields in vault item sync use the strict, padded standard alphabet. The
signature is 64 raw Ed25519 bytes, encoded as `signature_b64`. It covers the
purpose's signing separator followed immediately by the exact UTF-8 bytes of
the decoded `body` string; verify the received bytes, not a reserialization.
The writer serializes `body` as compact JSON. The wrapper, its body and the
AEAD associated data (AAD) reject duplicate and missing fields. A reader ignores
unknown fields of the wrapper, which the signature doesn't cover, and of a key
entry's body. It refuses unknown fields of a sealed entry's body and of the AAD.
In this section `?` denotes a field omitted when absent, not a JSON `null`.

A key entry's body is
`{box, machine_id, key_id, ml_kem_768_public_b64, x25519_public_b64, secrets_mode?}`. The public
halves are the raw FIPS 203 ML-KEM-768 encapsulation key (1,184 bytes) and the raw
X25519 public key (32 bytes). Here the **body's** `key_id` identifies the hybrid
key. It is the first 16 bytes of
`SHA-256(key-id separator ‖ ML-KEM-768 public ‖ X25519 public)`, encoded as 32
lowercase hex digits. Hash the raw bytes in that order, not the base64 strings.
The key entry must identify its box in the hub key and its bound machine, match
the recomputed hybrid id, and verify under the current binding's
`fleet_record_ed25519`, not a signing key supplied by the entry. A vault does
not publish lists to or read lists from a peer whose sync key has not verified.
An absent entry is `key_missing`, which appears in sync status but does not
degrade health or count as a refusal. A present entry that fails verification
is `key_unverified` and degrades health. These conditions replace one another,
and a verified key clears both. The vault verifies again when the entry or
binding changes and seals anew on a verified recipient key change.

`secrets_mode` is optional and states how the writer decides its secret
permissions: the string `"forwarded"` or `"fleet"`. Every vault now emits its
own stored mode, as the last member: `"forwarded"` until its secrets switch
commits, by command or by itself, and `"fleet"` after, so its entry changes once, at the commit, and the
sync writer publishes it again then. Absent means unknown. Any other value,
including `null`, is a malformed member, so the entry does not verify and the
peer is `key_unverified`. Like every body member it is inside the signed
bytes. The reader keeps the verified value to report it as the peer's
`secrets_mode` in `ck auth sync status --json` (`"forwarded"`, `"fleet"` or
`null`). If the key is missing or fails verification, the mode is unknown.
It grants nothing; only the secrets switch's readiness check reads it,
to wait for the vault holding the secrets to report `"fleet"`.

A features entry at `<own box>.features` says what this vault can read in the
others' lists. It uses the same wrapper, its own signing separator and the body
`{box, machine_id, capabilities}`. It is an entry of its own because older vaults
refuse an unknown member in a key entry or a list, but never read another entry. It is
the way for what a writer knows beforehand; [Vaults of different
versions](#vaults-of-different-versions) is the way for everything else.

* `capabilities` is a sorted array of distinct strings, at most **32**, each at most
  **64 bytes**. A reader ignores the ones it doesn't know. A vault declares
  `secret-rule-port/v1`, `sync-account-id/v1`, `sync-item-hold/v1` and
  `sync-local-program/v1`. `sync-item-hold/v1` says that
  this vault keeps a single item that it can't read and applies the rest of the list; nothing
  reads it yet.
* This body may gain members, and a reader ignores those that it doesn't know.
* It verifies like a key entry: under the current binding's `fleet_record_ed25519`,
  with `box` and `machine_id` equal to the box in the hub key and to its bound machine.
  A missing entry, one that doesn't verify, one in another box's place or one over a
  limit declares nothing.
* A vault writes it once per hub connection and only when it differs, under the rule
  for the key entry. Its own entry never starts a sync round; a peer's changed entry
  does, so what was held back for that peer goes out then. If the hub refuses the
  write, everything else keeps syncing.

A vault never puts a secret whose scope names a port or an IP address into the list for
a peer that doesn't declare `secret-rule-port/v1`, because such a vault may refuse the whole
list. The exception is an item that the peer already holds: leaving it out would delete
it there. A peer that stops declaring the capability therefore keeps what it has. Until
it declares it, the peer stands in the secret's
[`waiting_computers`](#secretlist).

A peer that doesn't declare `sync-account-id/v1` gets an API key's item at the same
version without its [`account_id`](#synced-values-and-local-fields). The item isn't left
out: a peer that only got the note that its own item was replaced would delete the key.

A vault never puts a [secret for a local program](#secrets-for-local-programs) into the list
for a peer that doesn't declare `sync-local-program/v1`, again except for one that the peer
already holds. Such a peer isn't named in `waiting_computers`: it could not use the secret
after an update either.

**Going back to an older vault:** its features entry stays on the hub, so the others keep
sending it such secrets, and it then refuses their lists. Before going back, delete every
secret with a port or an IP address, or mark it "this computer only". Secrets for local
programs need nothing: a vault from v0.6.0 on holds such an item without using or deleting it,
and shows `update_needed` until it is updated again.

A sealed entry's body is `{aad, enc_b64, ciphertext_b64}`. `aad` is itself a
JSON **string**; the writer encodes it once as compact JSON with these fields
in order: `writer_box`, `recipient_box`, `writer_machine_id`,
`recipient_machine_id`, `generation`, `writer_key_id`, `recipient_key_id`.
The last two fields identify the endpoints' hybrid keys. The AEAD and key
derivation use the exact UTF-8 bytes of the decoded `aad` string. `generation`
is a decimal JSON string with no sign or leading zero, in
`1..=9223372036854775807`; compare it numerically. A writer advances its
persisted generation on each write to that recipient. At the maximum it
cannot write again on that stream (`generation_exhausted`).

The reader verifies the envelope's fleet signature against the current
binding for the writer's box before opening it. The writer fields must match
the hub entry key and that binding, and the writer's hybrid key id must match
the verified key entry. The recipient fields and hybrid key id must match the
reader's own current values. The reader ignores unbound writers and replays,
and rejects misaddressed, forged, or tampered entries without moving the floor.
The size cap is **262,144 bytes inclusive on the entire encoded hub value**,
not the plaintext or the decoded ciphertext. The writer does not write an
over-cap value (`list_too_large`).

#### Binding and stream identity

The wire carries **no `pairing_id`**. As in [Hub login lists](#hub-login-lists),
the binding is a local join for the same peer fingerprint: the paired-computer
view and peer-key view must agree on that peer's pairing id
([`HubBindings::join`](../crates/claustrum-daemon/src/federation/hub_binding.rs#L84-L109)).
That check does not supply a mutually known pairing id for use on the wire;
the shared-login [`LoginAad`](../crates/claustrum-daemon/src/federation/hub_logins.rs#L18-L26)
does not transmit one either.

The stream identity is the member fingerprint **and the verified fleet-record
Ed25519 public key**, not the pairing id or box. A reader keys a writer's
retained list, floor and applied `abandon_id`s by that identity; a writer keys
its per-recipient state by the recipient's identity from its binding.

* Re-pairing the same machine with unchanged keys continues the stream. An
  entry from before re-pairing at or below the floor is a replay, not an applied
  list or a restore signal. The generation and floor do not restart.
* Changing the fleet-record key starts a new stream with a fresh floor. A value
  signed with the old key no longer verifies against the current binding. The
  computer may have a new, empty vault, so an item missing from the first list of
  a new stream is **not** deleted: the reader first takes over the old stream's
  live items, as it does for a removed computer, and then applies the new list.
  Items the new list still contains stay the writer's.
* A vault whose own fingerprint differs from the one it last exchanged items under
  runs on another computer, for example after recovery there. It joins as a new
  participant: every own item gets a new id with `from` naming the old one, all
  counters start again, and the peers' last lists are kept as values only.
* A later occupant of the same box has a different fingerprint and shares no
  state with the earlier occupant.
* Moving the same identity to a new box does not reset its stream. New entries
  identify the new box; entries addressed to or from the old box do not match
  the current binding. Items keep their ids, versions, creation times, values
  and `from` references; only the item `owner` box changes.

#### Hybrid seal and vault key record

`enc_b64` decodes to the 1,088-byte ML-KEM-768 ciphertext followed by the
32-byte ephemeral X25519 public key. Derive a 32-byte key with HKDF-SHA256:

* Salt: `SHA-256(AAD)`.
* Input keying material: ML-KEM shared secret ‖ X25519 shared secret ‖ ephemeral
  X25519 public key ‖ recipient X25519 public key (32 raw bytes each).
* Info: the seal separator.

`ciphertext_b64` decodes to a fresh random 24-byte nonce, the XChaCha20-Poly1305
ciphertext of the UTF-8 list or `ended` JSON, and its 16-byte tag, in that order.
Use the received AAD bytes for AEAD authentication as well as key derivation.

The vault-held `kem_key` record `kem:vault-sync:1` has a sealed **binary**
payload: the record marker below, then the 32-byte raw X25519 private key, then
the 64-byte ML-KEM-768 seed (`d ‖ z`, 32 bytes each). There are no length fields,
other fields or trailing bytes. The vault derives both public halves and the
hybrid `key_id` from the payload; it never stores the expanded decapsulation
key. `credential.get` never returns this record's material, and
`credential.open` and `credential.seal` refuse the marked payload. Existing
X25519 PKCS#8 PEM `kem_key` payloads are unchanged. Master-key rotation re-seals
the record without changing its `key_id`. If the record becomes unreadable,
the vault replaces the pair and publishes a key entry with a new hybrid id.

The following byte strings are format parameters. In the table `\0` means one
trailing zero byte; neither the backslash nor the digit is transmitted. All
other bytes are ASCII, with no trailing newline.

| Purpose | Exact bytes |
|---|---|
| Key entry signing separator | `ck-vault-hub/sync-key/v1\0` |
| Features entry signing separator | `ck-vault-hub/sync-features/v1\0` |
| Sealed list and `ended` signing separator | `ck-vault-hub/sync-list/v1\0` |
| Hybrid key-id separator | `cortexkit/claustrum/sync-key-id/v1` |
| Hybrid seal HKDF info separator | `cortexkit/claustrum/sync-seal/v1` |
| Private key record marker | `claustrum/vault-sync-key/v1\0` |

#### Synthetic hub entries

Both samples below use the synthetic writer at box `11111111111111111111111111111111`.
For signature verification, its test-only raw Ed25519 public key in standard
base64 is `86m/5hY4MBHYfDFJPsqusWJmi7Jyg1h1pF6S6iFZBkc=`. These are examples, not
production keys or deterministic seal vectors.

Key entry at `11111111111111111111111111111111.key`:

```json
{
  "v": 1,
  "body": "{\"box\":\"11111111111111111111111111111111\",\"machine_id\":\"11111111111111111111111111111111\",\"key_id\":\"711afea0ff0f39839a56ca596d02d803\",\"ml_kem_768_public_b64\":\"G+Q0+WWq+YwK3oh6CPNye/aiSXe+7EQh8joKiIw5YNHFquNTSOlSllKF0BMvb8KqhcWfnkU/XvNCYMShx6G3D5cM9fo6RHYuEFRDvnTHEACONGlkR1kuItYevRNjH1cbwggDLNcEAHeo9iGArJGISeJY4qsZB2hOEZOmShrBkOqE3EqJ40m8YJPMSbIM7uFvp9lBXxAvHIBalMaZlcFfo3cWAyvEiZI6M4Yx8Xchmeg/zsN9rNxgSlR+BDaFg0mZr8OhKKMeiOkHKhUftkkKRCAng0t50ncj0+mmnNSq4GAdELpJgMwR0SLDleHNbVagzGdHgmdC1DNd3iCrbQOKW4ubuRa8fAxU9tnJFPEYUsIndWgyB7A0xyqbYBaQihg1lGsn4ioHY+SNUDAhEhpkw+aiLjg4dmjDHBDCZCQulyOHAdBHJ+XIu8YdBRODkhQt/nohhCVHrKNek3aypulYQHqljHML3hqAk3nCgNUP44ghOEas85sk6eRrl1idD3ceWuNIs4KN2YULN4NSMsInJnqILuCL/2VRqtCCjDygEzi3OIINE8SZh4BlyhNpmpavdpdBWPcw2OMeGvuL20ovFfhQxFh7PjVKOelRU9hexIKC0Lanhip/1WdtzdEnwXaLrRqbszkne1WbSylTo2O7wYJnkwNjAbmnA9QtLcSjyFangJCbx7u0DsCjcrBP7vgIVjIlsyCiWFMIS+Av8QYwv2O8z7bMp1bK/CMxyYUpaRaKf5IboNl8MxszNpSdf/cydoY/RKied3tct7CWoPacsJYB3Aeik+Ju68ukd3YhX/KGMiaX76cTKLkN+6VHHugIjpwMsubFCVVa1FvJzCU3ynA9lttvCNeM2AFPOWiBd1c4RMV96qx7qqsbbJDORbATKaJI2sgF+kpQnFwB9IVQ/6h6tBEi8doakuvMNpmR4oCEZWEl9dGRt1y8lbEksZjBwWKnt+AMaGGdUcWs2uEen3GgqpcR32JhUgUMMVV7NXqnVIW6DrhDGIIFAvU9BnOK25pz+XgjfNcMjEiMS2q/APIxoAFBk+GohcOp25VPfRUEpuIRFSfBcbMXWnl+HCdyj6Ogq9FerVQlHbkTYGJxtkmIqCnAB1UQC0ZQnAejEjChdeOgJqR9AiIA1yyN4+YHOkMR72g3YMojFbMuuWljp2FazFlNVMc+3uxPJ+pIFyWOSWmh1ZbK3rp6FKiVLUG5KbQ/JbFlciC2a0NNorCZUuQUI8cdFfwd3DROwnhFWMId/6MUkhlvATnC32urY+Vhl8hg+euCqWg1rfNp3cONUyBzScCtoRu4oIpiK7UBGdiPdIjHT1cT3qw6lhS6FggURmQiMaRa74YniYZHPQYwlGht93x0RiS6UoZFRGhwQpdvSGsVtbdpXAgxlshA1osq25FrEVI3FBzAW/Qn+hqs8DKx5ZkjJXaCuQMfw5EWShQUz3qC0tcl6bR45MA5GEM8cRIbzmZM+zVLn/YFrNudmUOJEnh/WRuZsKExlMTJ7atmyRaZecuATmuKO8Jt7gIJ9KZOoSWQ5vut7bkvTCXrR1czl6PnyXBjox44iw4XT1M=\",\"x25519_public_b64\":\"Ff2UuS9a8gZmfV8S1qXi6rgggg6ALUYSalHhSvFKMiI=\"}",
  "signature_b64": "u0SHpbUmZia0UYHwM6kxqCfRoqoY3f7NAgXzXoNXjGnhhLcb0SiUXISuEUBYTQKOwutTT5LSMBODux108ZXWCQ==",
  "key_id": "25c628cfb7c6cca3"
}
```

An `ended` entry, after generation `"42"`, at
`11111111111111111111111111111111.22222222222222222222222222222222`.
Its entire decrypted plaintext is `{"kind":"ended"}`:

```json
{
  "v": 1,
  "body": "{\"aad\":\"{\\\"writer_box\\\":\\\"11111111111111111111111111111111\\\",\\\"recipient_box\\\":\\\"22222222222222222222222222222222\\\",\\\"writer_machine_id\\\":\\\"11111111111111111111111111111111\\\",\\\"recipient_machine_id\\\":\\\"22222222222222222222222222222222\\\",\\\"generation\\\":\\\"43\\\",\\\"writer_key_id\\\":\\\"711afea0ff0f39839a56ca596d02d803\\\",\\\"recipient_key_id\\\":\\\"a4a4f5498c2815941ea129c4eb5e3c4e\\\"}\",\"enc_b64\":\"EQdz/oXaZzLkoiTBhfNHBVN+xvk8t/0hqSxHS5WAK0cSwXxYq1bNzwCAY5Xofev2tE9bnl/mY1sbUX5cTn9XY2o6tCOtvPfpx6wQeXp1wlxexzVudR/dwVsWl1TydMs6TyrrR55a9FaiP1Xvv+M+TdAH+NmCZCHi93ObDvJK9GUPf5lMedaps6y2o/Y+0NZs39kpwsP82wFyjbDlo9RHFuZy8IrEhxOFwAtSJK4bhPvwgF8RrvgGWeay5NfLxJ5rDLDigOWZ6nCfpoKnrSJglHHXqZOIT/7pRebGSTuwxB705lOuoZhb4sInLKqOAFmkj2bbfme0RxOWMg3HOvApLUisu3HqbL53Z/pXQxU5MaKR1h3vEIybD+/xUGymLlyfCbA/jIQW2QI1uzdcOCcvCgH2IMuJ9i3CZToI5VaHIJ8pWneDr1EePpQHbCO+OJOZzs4NHDPAQTMlv1bg/hdxARNyxJYMuMRj7ZABV2dqC48KvgWPq+cbi3No4Mq3tvGV85wUtrJfbXbETE/KpXGSzID/KQi5zRa8TkkjigGmBl9UEfTcfQuo30gLU4Z6iCgfqWDA0yyqUyVtjxOTCGbguvQ7G9bFhmPff8g6jmUnq+6vl1VBcW+1UT1EpDrif2kAq65s6DihlCnVOOI4LwGuRPa80MDp8LDAok6noy6Bc7laj7BumOFvhacEeI6GL/8JpGUEbR1IE49f6uc3k6VRqp+4w6gnqJmCkeUhRSns2XDg1Y5c3YHFyEw+MeQEcYnTT6B4hxZjBlQSTPw/m2NxIe7E5VAcsJn2PutGI9NNJ1JYgEuWtK/S0Oxbg0CnEUMjKfbdjSMljiz7ToPlm9Lj1oKLdDeu61Ow6P2DpEkpaWyPCrnj8RRgO/07vyi5dBkPlxRuozXyAiKKcrpcRxyDVv+Lv3qJtErpYYniXX8vJtr0tmAdOuGibvNhYeaqJQr0FBlI2s6K6jxrBOymhgMJWgEvw1ukCvQQTVyLuv5LLH1lG8NE0kgDtKdtIoKGisyOkxr2J/OepphVbPrh/rxXn0en14msPh+EXd0Q+0BQFKRF36d6p5kZc40BK6CIQWBazwPcfcpX/yyZPCqfMUSgzK2oC8SwN4FwVmOMpMdXEzvpxTzygJWA/jdgHJnBOpM2RfeTFy4G0XjDgaWyrR5/zFpTyYuqA96oUCOOdiXmuOTZRBdYEW+RRZfZUgVArMrnaAPoP0IbjMN0Ngbe4vD3hM1gIehRlxBMnZIvNuyN5VlGuYkjgIfOomlBdK7/6ymCiTKmJFuHgs8znkdXG/MzAOkx//w394uaql6UMfVH7HpMehzPRwRrtWUIHaxS3zk+dG00iIBjlSdjFu5kJYoXBBYUlrS5K/MOTRPyxshKssueOHf9/bzmDyd9RW1G5gU1DDEhH8Svpeusvrd2kLtLgKhskLwOW4C6DPnhgnxQUYhAa6LppEe+uHOgPmDItWsktXtc8nQ2tEQ05iS6UKDFCw==\",\"ciphertext_b64\":\"NErnn4VAy9SOYUhGYuafCbPppuAqJGXcImAeAK91hMNK7Mo+Y3AkEl0fx210j6XWuKJAMXaUF1k=\"}",
  "signature_b64": "lGqHaIuwXP14YpJo/yL7eJSUGAElZyEIuFiOha2oyeqh/vip66M/j/iSXXV0hUnQJITAZSzfMBqrwClwa8VNCQ==",
  "key_id": "25c628cfb7c6cca3"
}
```

#### Vaults of different versions

A vault may be older than the one that writes to it, and doesn't have to be told. It
reads a list like this:

* **The frame decides about the list**: `kind`, `generation`, `abandon_id`, `for_you`,
  each note, and each item's `item_id`, `owner`, `version`, `created_at_ms` and `from`.
  If one of these is wrong, the whole list is `list_rejected`.
* **Whether an item can be read decides only about that item.** An item waits if the
  reader doesn't know its `name.domain`, a member beside `value`, in `name` or in `from`,
  or anything in its `value`, or if the value breaks a rule for local creates. The rest of
  the list applies.
* **Unknown members of the list and of `for_you`** and its entries are ignored, as is
  every unknown member of a key entry.
* **A note with an unknown member** is neither carried out nor listed in `notes_done`.

A waiting item is kept exactly as it came, sealed with the retained list, and is listed in
`held`. It creates, changes and deletes no row. While it waits:

* A row of its name keeps its value and settings. Of the readable items, only the one that
  the row already holds still changes or deletes it. If there is no row, a readable item of
  the name is installed.
* A change, removal or resolve of the name on this computer is refused with
  `sync_update_needed`, whoever asks for it, and so is a new value under the name. A row
  marked "this computer only" is not concerned.
* It gives this vault no reason to send a note about another item.
* `update_needed` is active for the writer in `ck auth sync status`, and also for a waiting
  note. The row's `sync` carries `update_needed: true`.

A waiting value that this vault has to take over from a computer that left or started over
is published unchanged under an item of its own, as every value is. An item with an unknown
domain, or with an unknown member outside `value`, can't be published under another id,
because that member may be about this very item. The vault keeps it, reports it as neither
held nor deleted, and takes it over once it can read it.

When a vault that can read a waiting item starts, it installs the item from what it kept.
Nothing is sent again. It then also carries out and acknowledges a waiting note.

**The promise to later versions.** They may add members and values to an item, members to a
list, to `for_you`, to a note and to a key entry, and new domains. Whatever an earlier reader
must not ignore needs a new `kind` of plaintext: an unknown `kind` is `list_rejected`. A known
`kind` keeps its frame. A new value of `secrets_mode` or of `kind` in `regressed`, a new
member of the AAD or of a sealed entry's body, and a `null` in place of an absent member are
refused by earlier readers, so they can't be used.

A secret for an address that is not allowed any more waits like the others, but an update
doesn't help. It sets neither `update_needed` nor the member, and its row can be deleted.

#### List plaintext

The plaintext is UTF-8 JSON with one of two shapes:

* `{kind: "list", generation, abandon_id?, items, notes, for_you}`. Its
  `generation` must equal the authenticated AAD generation. `items` and `notes`
  are arrays, present even when empty.
* `{"kind":"ended"}`. It uses the same signed and sealed envelope,
  with the generation carried in the AAD only. It is not an empty list and
  does not replace the retained items or consume the applied-list floor.

`abandon_id` is a random 128-bit id encoded as 32 lowercase hex digits. It is
absent before the writer has abandoned. A vault that never published also starts
with one if the hub holds an earlier vault's entry at its address, or if it joins
as a new participant. After abandonment, the writer includes
it on every list, starting with a list with no items or notes. A reader acts on
each new id once per writer stream, using only its own retained list of that
writer for hand-over before applying the new list. Missing the empty list does
not skip the hand-over: the next normal list still carries the id. If the retained
list cannot be read, the reader keeps the rows it serves from it as own items.

A restored vault ends an own item for a peer's `held` report only if that report
names a higher version, and for a `deleted` report only if it names at least the
version held here. Otherwise it keeps the value under a new id. This also applies
to a backup from before the first exchange.

| Item member | Meaning |
|---|---|
| `item_id` | Random 128-bit id, as 32 lowercase hex digits. Bound at first receipt to the writer's member fingerprint, not its box. A retired id is never used again. |
| `owner` | Current box id of the vault that owns this item; must equal the writer's box. |
| `name` | `{domain, id}`: `domain` is `secret` or `credential`; `id` is the secret name or credential id respectively. The `id` of a secret for a local program is `<name>@<machine id>`: see [below](#secrets-for-local-programs). |
| `version` | Owner-raised integer in `1..=9007199254740991` (`2^53−1`). New items start at `1`. An edit at the maximum retires the id and creates a new item. |
| `created_at_ms` | Creation time in Unix milliseconds, a nonnegative safe JSON integer. An edit does not change it. |
| `from?` | `{owner, item_id, version}` of the source of a hand-over or kept-only item. Allowed only at version `1`; an edit or resolve that raises this item clears `from`. The source's owner box is the one the writer saw, not necessarily its current box. |
| `value` | The fields for `name.domain` below. |

Each replace note is `{owner, item_id, version, handover?}`. It targets the
exact version the writer saw; `owner` is the box it saw and matching uses
`item_id`, not the current box. `handover` is `true` for a hand-over note and
omitted for an ordinary note. It remains meaningful even when the item made
during hand-over has been dropped or when the hand-over made only a note. The
list carries only the writer's own items. Omission from the owner's latest
valid list deletes the omitted item; no vault publishes or raises another
owner's item. There is one writer per item id, not per name: after a hand-over
or restore, one vault can own and publish several live items of the same name
with different values, and they stay candidates until an edit or a resolve.
A note or local deletion memory can suppress a retained item
without changing the original owner's list.

`for_you` contains **only feedback about the recipient's present stream**. It never
names an item of an earlier stream of the same computer. All five members
are required; the last four are arrays, empty when there is nothing to report.

| Member | Shape and meaning |
|---|---|
| `floor` | Highest generation of the recipient's list this writer applied, using the generation encoding above or `"0"` if none. |
| `held` | `[{item_id, version}]`: versions of the recipient's items this writer holds, whether or not it can read them, leaving out items its deletion memory suppresses (memory at or above the held version). |
| `deleted` | `[{item_id, version}]`: the recipient's items in this writer's deletion memory. A list that would be too large leaves out the oldest ones that every current computer has confirmed. |
| `notes_done` | The recipient's replace notes, each in the note shape above, whose target is in this writer's deletion memory at or above the note's version. |
| `regressed` | `[{item_id, version, kind}]`: items that caused this writer to reject the recipient's latest list as `history_regressed`. `kind: "held"` reports the version this writer holds; `kind: "deleted"` reports the version at which the recipient had omitted the id. |

An id in feedback may be unknown to a restored recipient. Only current,
listed, key-verified peers whose lists verify can supply acknowledgements or
restore signals. Feedback never imports an item value, adds a replace note,
or supplies a fact about a third vault. A change to `floor` alone rides on a
later write and does not trigger a write.

A writer drops a note only after every recipient's latest list acknowledges
it and the latest applied list from the target's owner omits the item or
shows it above the named version. Notes targeting a removed owner's items
are never dropped. An owner that retires an item because another vault took it over
sends a hand-over note for its own item, so that nobody reads the omission as a
deletion. When a vault takes over a writer's items, it also passes on that writer's
notes that the target's owner has not answered, if the writer's list has a value of
the same name. Without one, the noted item counts as live again if its owner's latest
list still shows it.

Before applying, the reader validates the frame of the **whole** list, with
unique ids and well-formed unique notes, and the scope of
`for_you`. It rejects an item bound to a different fingerprint. A version
regression, a different value at the same version (an `account_id` that only one of
the two has is no difference), or the return of an id the
writer previously omitted is `history_regressed`. A value that the reader can't
read is compared as it came. Omission is judged on the
whole list: a name the reader keeps on its own computer only is ignored, not omitted. No rejection moves the floor,
changes a row, or applies a valid prefix of the list. A valid list commits with
its floor, deletion memory, and any hand-over together.
If the previous retained list cannot be opened, the vault still checks the
authenticated writer, last known version and omissions, but cannot compare the
lost value at the same version. A fresh valid list can repair that retained
stream; status counts repairs and records the last repair time.

Synthetic list plaintext, for generation `"42"`, from box `1111…1111` to
`2222…2222`. The writer carries a hand-over item and its source note; the
feedback is about the recipient, not a second list of values.

```json
{
  "kind": "list",
  "generation": "42",
  "abandon_id": "ffffffffffffffffffffffffffffffff",
  "items": [
    {
      "item_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "owner": "11111111111111111111111111111111",
      "name": {"domain":"credential","id":"opaque:example"},
      "version": 1,
      "created_at_ms": 1700000000000,
      "from": {"owner":"22222222222222222222222222222222","item_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","version":2},
      "value": {"kind":"opaque","payload":"ZXhhbXBsZQ==","provider_ids":[]}
    }
  ],
  "notes": [
    {"owner":"22222222222222222222222222222222","item_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","version":2,"handover":true}
  ],
  "for_you": {
    "floor": "7",
    "held": [{"item_id":"cccccccccccccccccccccccccccccccc","version":3}],
    "deleted": [{"item_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","version":2}],
    "notes_done": [{"owner":"33333333333333333333333333333333","item_id":"dddddddddddddddddddddddddddddddd","version":1}],
    "regressed": [
      {"item_id":"cccccccccccccccccccccccccccccccc","version":3,"kind":"held"},
      {"item_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","version":2,"kind":"deleted"}
    ]
  }
}
```

#### Synced values and local fields

`secret` values are `{kind, scope, material}`. `kind` is `agent_api_key`,
`site_login` or `local_program`. `scope` is the canonical object emitted by
[`SecretScope::use_fields`](../crates/claustrum-model/src/agent_secret_validation.rs#L215-L251):

| `kind` | `scope` |
|---|---|
| `agent_api_key` | `{host, path_prefix, port?, location}` or `{rules: [{host, path_prefix, port?}], location}`. No path restriction is `path_prefix: ""`. Rules sort by `(host, path_prefix, port)`, where a missing port counts as 443. See [Ports and IP addresses](#ports-and-ip-addresses-in-api-key-rules). |
| `site_login` | `{origin}` or `{origins: [...]}`, sorted by origin in the array form. |
| `local_program` | `{program, use, targets}`, for example `{"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}`. |

`material` is base64 of the framed plaintext in [§ 15, Binary byte layouts](#binary-byte-layouts):
the plaintext tag and either the key bytes, the username, password and
optional `otpauth` URI, or the password for a local program. Scope and material must pass
the local create validation. A removal or a change to
kind, scope or material deletes the old row and its incarnation's grants and
pending requests. A changed value is installed with a new incarnation. Switching
the backing item without changing the value keeps the existing row, grants and
pending requests.

##### Secrets for local programs

A sudo password is good on one computer only, and each computer usually has its own secret
named `sudo`. So the item's `name.id` carries the computer: `<name>@<machine id>`, with the
machine id as 32 lowercase hex digits, as in `sudo@11111111111111111111111111111111`. `@` can't
occur in a secret name. The secrets of two computers are therefore two names, which never
conflict with or replace each other. The id and the kind must fit: a `local_program` value under
a plain name, and any other kind under a name with an `@`, make the item
[wait](#vaults-of-different-versions).

* **Only the computer in the name uses it.** The vault there keeps the secret as a row, like
  any other. Every other vault keeps only the sealed item. It has no row, so
  `secret.use` answers `not_found`, no card asks for it and no permission can name it. It is
  listed in [`programs_elsewhere`](#secretlist) and can be deleted there with
  `admin.secret_delete`, and that deletes it everywhere.
* **The vault records the computer of each such row** and compares it with its own machine id
  at each use. At every start, before it serves anything, it looks whether that id
  changed, because the vault was restored on another computer or the computer got a new
  identity. The rows of the earlier computer then stop answering. A synced one leaves
  `secrets`, with its grants and pending requests, and is listed for its computer. One
  marked "this computer only" stays listed with `unusable_reason: "other_computer"`. If the
  first id comes back, both work again, and a synced one needs new permissions.
* If the supervisor names no machine id at a start, no such secret of a known computer
  answers until a later start has one. The lists then show it as usual, without a reason. A row that was saved before the vault ever learned an
  id works here and starts to sync once the vault learns it.
* The hand-over keeps the secrets of a removed computer like every other value. They stay in
  the list until somebody deletes them, and go back to that computer if it returns with the
  same machine id.
* A copy of a whole computer, made with Migration Assistant for example, has the same machine
  id. A vault can't tell the two apart.

A vault that doesn't use fleet permissions yet and is the
[home of the others' secrets](#secret-home-one-vault-holds-every-fonso-secret) still answers their forwarded sudo requests with
the secret saved on it.

`credential` values have the following shape:

| Member | Meaning |
|---|---|
| `kind` | One of `api_key`, `cookie`, `dsn`, `opaque`, `token_key`. |
| `payload` | The exact stored payload bytes, base64-encoded. In particular a `token_key` carries the stored fields, not a minted token. |
| `expires_at_ms?` | Stored expiration time in Unix milliseconds, when set. |
| `resource?` | Stored resource string, when set. |
| `label?` | Stored operator label, when set; not observed identity. |
| `categories?` | Sorted, distinct category names. When absent, the reader applies its own [default categories for a local create](../crates/credentials-core/src/store_registered_providers.rs#L200-L216) of that credential; `[]` explicitly means no categories, not defaults. |
| `provider_ids` | Sorted, distinct stored routing provider ids, present as `[]` when there are none. |
| `gateway?` | Stored `{base_url, auth: {header, scheme}, headers: [{name, value}]}` when configured, with normalized settings and headers sorted by name. `base_url` is only inside `gateway`. The existing remote-read and transfer rules for gateways are unchanged. |
| `plan?` | The operator assertion `{plan_tier, since_ms?}` from [`admin.set_plan`](#adminset_plan). `since_ms` is the supplied start date in epoch milliseconds, not an observation time. |
| `charge_basis?` | The operator override `{basis, allowance?}` from [`admin.set_charge_basis`](#adminset_charge_basis). `basis` is `metered_api` or `subscription_included`. Only `metered_api` can carry the monthly `allowance: {amount, unit}`; only API keys and gateways can carry the override. |
| `account_id?` | The provider account id that the key needs next to it, only for an API key whose [catalog row asks for one at login](#loginproviders) (today Cloudflare Workers AI) and only when the writer knows it. It has the shape that login checks: 32 lowercase hex characters. |

Absent `plan` or `charge_basis` means that no override is set. Changing or
clearing either setting is an item edit even when the payload is unchanged.
Receivers apply both settings in the same transaction as the credential; an
absent setting clears the corresponding stored override. A plan start date
uses the positive exact JSON-integer range; the receiver does not compare it
with its own clock. See the [recorded sync value and receiver row](../crates/credentials-module/tests/fixtures/sync-conflict-listing-v1.3/).

`account_id` is stored as the record's identity, so the receiver serves it from
`credential.list_scoped` and `credential.get_scoped` like the vault that did the login. A
value of another shape, or one on a key whose row asks for none, makes the item
[wait](#vaults-of-different-versions).
An absent `account_id` means that the writer doesn't know it: it never clears the one a
receiver has while the payload is the same. A changed `account_id` alone is an item edit
and gives the receiver's row a new `record_version`. `admin.set_identity` publishes the
new account id in this way without `items`; it replaces equal copies only, never a
different key of the same name, and an account id cleared on one computer isn't cleared
on the others. While the name waits for an update, it is refused with `sync_update_needed`.

When a vault's row has the account id and the item it uses lacks it, the vault publishes
it by itself: it raises the item if it owns it, and otherwise replaces it, if the owner
declares `sync-account-id/v1`.

No OAuth, signing or KEM credential is eligible. Writers omit the
ineligible-kind fields `refresh_adapter`, `oauth`, `audit_each_signature`,
`operator_sign` and `agent_ssh`. An item with a non-default value for any of these
fields [waits](#vaults-of-different-versions) (the first two and `agent_ssh` default
to absent, the two flags to `false`). Received credential values pass the same field
validation as local creates before they become a key. A removal or kind change deletes the old row through the
[local removal path](../crates/credentials-core/src/store_credentials.rs#L2207),
including removal of its handles and token-end projection. A same-kind
credential replacement is in place and updates the token-end projection in the
same transaction.

Local-only fields include row incarnation, `record_version`, `source`,
`created_by`, `identity` (except `account_id` above), the operator plan's observation time, `detected_plan` and
`detected_plan_tier_observed_at_ms`. They are not item value members. A row
created by sync uses source `sync` and creator `sync:<owner machine id>` where
applicable, with no observations. Replacement keeps the row's source and
creator. It keeps observed fields only if the credential payload is unchanged.
The state is local too: a credential switched off here (`retired`) stays off through
every incoming change, also a new value or a new item of the same name, and
`needs_reauth` ends only with a new payload.
Thus a sync-created cookie cannot be replaced by a local deposit
(`DepositCookieNotPermitted`), but an existing locally deposited cookie remains
replaceable by its original creator after a sync update. A local observation
alone does not publish an item. Grants, pending requests, settings, receipts
and vault keys never sync. Owned item values, retained lists and duplicate
candidate values are sealed at rest under the vault master key. Sync never
exposes values in listings or diagnostics.

#### Listing duplicates and resolving a candidate

An existing eligible name is synced once the vault has a Computer Box ID and
the name has a live sync item; before that, listings omit `sync` and changes
remain local. A synced row on trusted Desktop `secret.list` or `connectors.list`, on a
paired phone's `secret.list`, on
authenticated `admin.status`, or `ck auth list --json` carries
`sync: {items: [{item_id, version, owner, created_at_ms, in_use}]}`, even when
it has only one item. It also carries `update_needed: true` if a newer vault changed the
name in a way that this one [can't read](#vaults-of-different-versions). The member is
absent otherwise. `items` then lists only what this vault can read, and may be empty; see
[the samples](../crates/credentials-module/tests/fixtures/sync-update-needed-v1/).
The items are sorted by item ID. `owner` is a Computer
Box ID (32 lowercase hex digits), and `in_use` is always a boolean. Neither
item values nor their digests appear. This member is independent of
`sync_conflict`, which keeps its existing shape and ordering.

For one name, the equality projection is kind, scope and material for a
secret, or kind and payload for a credential. Equal copies merge without a
choice; the earliest copy's metadata wins, including its plan, charge basis and
allowance and account id. This can discard an edit made independently to an equal copy.

When more than one group is live, each vault chooses for itself, until a person
chooses for all:

* A key in use never changes to another value by itself, whether the vault had
  the value itself or received it. A third computer, or a pause, changes nothing.
* When the owner replaces or deletes the value in use, the vault follows that
  change.
* Only where nothing is served yet, or the value in use was deleted, does the
  earliest item count (least `created_at_ms`, then least `item_id`).

So two computers can serve different values of one name until a person chooses;
`in_use` says which one this vault serves. Earlier versions serve the earliest
item on every computer. An existing authorized
inventory row for the name may add `sync_conflict: {candidates: [...]}`; the
member is omitted when there is no duplicate. Readers also accept listings
from vaults that do not send this member. There is no new inventory or visibility
grant. Each candidate carries `item_id`, its current `version`, `owner` and
`created_at_ms`. `version` is the same integer as on a sync item: 1 through
`2^53−1`.
Exactly one, the item being served, also carries `in_use: true`; other
candidates omit `in_use`. List every live candidate, including the one being
served. Candidate values and value digests are never listed.

The member appears on `result.secrets[]` for the [trusted desktop's and the paired
phone's `secret.list`](#secretlist), on `result.rows[]` for [`connectors.list`](#16-vault-connectors-connectorslist-connectorswatch),
and on `result.credentials[]` for authenticated `admin.status` (including
[`operator.op`](#20-operatorop--desktop-vault-operations)). `ck auth list --json`
passes it through on `credentials[]`. The human `ck auth list` and `ck auth secret list`
print the candidates under the existing row. See the [desktop exchanges](../crates/credentials-module/tests/fixtures/sync-conflict-listing-v1.2/)
and the [original exchanges without a candidate set](../crates/credentials-module/tests/fixtures/sync-conflict-listing-v1/).

For example, the following is the optional member on an inventory row, not a
standalone listing response:

```json
{
  "sync_conflict": {
    "candidates": [
      {"item_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":1,"owner":"11111111111111111111111111111111","created_at_ms":1700000000000,"in_use":true},
      {"item_id":"cccccccccccccccccccccccccccccccc","version":2,"owner":"22222222222222222222222222222222","created_at_ms":1700000001000}
    ]
  }
}
```

`sync.resolve` is a mutation on the existing trusted desktop operator carrier
(see [§ 20](#20-operatorop--desktop-vault-operations)). It accepts `{id, keep}`
and an optional `candidates` array: `id` is `secret:<name>` or `credential:<id>`
and `keep` is the chosen candidate's `item_id`. `candidates` contains 2 to 256
`{item_id, version}` pairs with unique ids in ascending lexicographic order,
including `keep`. Each item id is 32 lowercase hex digits, and each version is
an integer from 1 through `2^53−1`. The cap applies only to the request, not the
listing; each candidate is a distinct live value, so a real listing is
expected to stay well below the cap. Several candidates can have the same
`owner`, so identify them by item id and version, never by owner. Desktop should always send the full set
of ids and versions it showed, sorted by item id rather than display order.

Success is `Response.result: {"status":"resolved"}`. In the write transaction,
the vault checks that `keep` is still live for that name and, if `candidates`
is present, that the ids and versions match the full current live set. An edit
can raise a version without changing the item id, so an id match alone is not
enough. Without `candidates`, only the chosen item is checked. Resolving is an
edit with the kept value: raise the kept item if owned, or create an owned item
if not. When a version cannot rise, or
the kept item existed before the current recovery mode (from startup or bucket
reset until the startup check finishes), retire the owned id and create a new
one instead. Retire the other owned items and write exact-version notes for all
peer-owned live items of the name, including the kept item if it was owned by a
peer. The resolve never writes an item owned by someone else.

| Refusal | Where | When |
|---|---|---|
| `operator_carrier_required` | Classless route `Error` (§ 20) | The route lacks the required trusted operator carrier, before parameters or candidates are inspected. |
| `invalid_params` | Classless transport Error (§ 1a); signed `admin.op` uses `admin_refused` with `invalid_params/permanent` in the message | Invalid selector, `keep`, or `candidates`. |
| `not_found` / `permanent` | `Response.result.error`; signed `admin.op` uses `admin_refused` with `not_found/permanent` in the message | No such live candidate of that name, or a candidate id or version changed. These refusals are indistinguishable and write nothing. |

The local operator command
`ck auth sync resolve --id <selector> --keep <item_id> [--candidates <id:version,...>]`
uses the same validation, transaction, and usual CLI exit codes for permanent
refusals.

Example request parameters and complete success response body:

```json
{"id":"credential:opaque:example","keep":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","candidates":[{"item_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":1},{"item_id":"cccccccccccccccccccccccccccccccc","version":2}]}
```

```json
{"result":{"status":"resolved"}}
```

After a lost `sync.resolve` reply, reread the row (in `connectors.list` or
`secret.list`) and apply the same rule as [`manage.sync_resolve`](#phone-changes-manage):
once the row has no `sync_conflict` member (no choice open any more), a
`sync.items` `item_id` that isn't among the sent `candidates` item ids, or is `keep`,
means the choice is made, while an `item_id` of one of the candidates that weren't
chosen means somebody decided differently. Sending the same request again is
harmless (with `candidates` sent, once they no longer match live state it is refused
`not_found` and writes nothing, as above). The same row transitions recorded on the
phone route are in
[`manage-resolve-after-v1`](../crates/credentials-module/tests/fixtures/manage-resolve-after-v1/README.md).

#### Changing a synced name

A person replacing or removing a synced credential, deleting a synced secret,
or changing the credential's synced metadata sends `items` at the operation's
top level. Use the complete reviewed set from that row's `sync.items`, retaining
only `{item_id, version}`. The validation is the same as for `sync.resolve`,
except a change accepts **1** to 256 unique IDs in ascending order. Do not send
an empty array or `null`. Show that the change reaches all the person's computers.

This applies to `admin.remove`, `admin.secret_delete`, `admin.set_category`,
`admin.set_providers`, `admin.set_plan`, `admin.set_charge_basis` (v2 and v3),
`admin.set_this_computer_only` v2 and `admin.secret_set_this_computer_only` when
setting the mark (and so for their phone counterparts, which take the set in any order),
replacement modes of `admin.store` (including a v3 marked replacement) and
`admin.store_with_media_choice`, `admin.store_with_identity_policy`, and
replacement `key.create` and key-mode `login.start`. CLI changes read and send the
set themselves. `admin.secret_delete` v2 takes an optional `computer`, the `fed-computer:` id of an entry
in `programs_elsewhere`. It then deletes that computer's
[secret for a local program](#secrets-for-local-programs), and never this computer's own one of
the same name. `items` is then required and is that secret's `sync.items`. Different live
values don't refuse it, because none of them is kept. An unknown name or computer is
`not_found`. Create-only operations (`admin.secret_put`, phone secret deposit,
`key.deposit`, `apikey.create`, `gateway.create`) still refuse an existing name.
Gateway configuration is fixed at creation; label is selected at creation and
stored expiry and resource changes ride on a record replacement. Local metadata
not projected into sync (such as state, identity and detected plan) is not part of this rule,
and neither is the account id that `admin.set_identity` stores.

Credentials and agent secrets marked [this computer only](#adminset_this_computer_only) are never
seeded, published or re-published. Incoming items with a marked credential's or
secret's name
are ignored: their values are neither applied nor retained, and they appear in
neither `sync.items` nor a conflict listing. They cannot block a local change with
`sync_conflict_unresolved`. The vault logs the ignored name once per process at
INFO, without the value. The mark never travels in a sync item. The v1 mark
operation and an `admin.store` v2 replacement that sets it neither review
`sync.items` nor send a note about a peer's item; they are refused with
`sync_update_needed` like every other change. The v2 mark operation, the
secret mark operation and an `admin.store` v3 marked replacement review the set
and delete the name from the other computers, as described under the mark
operation. When the marked row is deleted or its mark is cleared, the vault reads the
peers' current lists once more, so their items of that name arrive without a new edit.

| Refusal | When |
|---|---|
| `invalid_params` / `permanent` | A supplied set has an invalid shape, item address, order or count. |
| `not_found` / `permanent` | A supplied set no longer matches: an item was added or removed, or a version changed in place. A request without `items` also gets this code when the name has no local row. No row, audit entry, replacement note or retirement is written. Refresh the listing before trying another change. |
| `statement_outdated` / `permanent` | The request has no `items`, the form that predates reviewed sets, and the name exists and is synced on this vault. Nothing is changed. The client must be updated, and the person reviews the name again. |
| `sync_update_needed` / `permanent` | A newer vault changed the name in a way that this one can't read. Checked before the set. Nothing is changed. The text is "This key was changed by a newer CortexKit on another of your computers. Update CortexKit here first." |
| `sync_conflict_unresolved` / `permanent` | The full set matches, but the name has different live values. Resolve the name first. Keeping the name on this computer only is refused only if this vault also looks after another value of the name for a removed computer. |

`admin.reclassify` is not a trusted Desktop operation. On signed admin and the
CLI it needs no per-name sets, but refuses the entire operation with
`sync_conflict_unresolved` and a count if a name it would change has different
live values, and with `sync_update_needed` if it would change a name that waits for an
update. The CLI reports how many synced names it would update.

Module writes do not acquire a reviewed set or refuse a conflict, but no write changes a
name that waits for an update. An admitted
cookie re-deposit replaces the configured module's current value as before,
including normal sync replacement notes and retirements. Local-only observations
such as `report_auth_failure` do not pick a candidate or change the sync set;
refresh retains its existing write rules.

`statement_outdated` is checked only after the route's own admission and the
name's existence, so an unadmitted caller or an unknown name still gets its
existing refusal. A request without `items` for a name that is not synced works
as before. A sealed transfer with `--replace` has no reviewed form and keeps
`not_found`.

See the [real handler exchanges](../crates/credentials-module/tests/fixtures/sync-change-sets-v1.1/)
and the [review refusals for plan, basis and allowance](../crates/credentials-module/tests/fixtures/sync-change-sets-v1.2/).
The original [v1 recordings](../crates/credentials-module/tests/fixtures/sync-change-sets-v1/)
are unchanged and show the earlier `not_found` for a request without `items`.

## 15. Fonso secrets

A Fonso can use a password or API key without the model ever seeing it, and a scheduled
flow run can use one without waking a Fonso. Three kinds of caller reach this surface:

* **Senders** (`reserved:aft` and `reserved:cerebellum`) call `secret.use` for the Fonso
  scope they are serving and receive material only for a call a live grant covers.
* **Basal** (`reserved:basal`) asks for a flow grant to be approved at install with
  `secret.request_flow_approval`, releases one with `secret.use` from a flow run, and
  revokes grants with `secret.revoke_flow_grants`. This is the only caller of those three
  operations, and the only caller whose `secret.use` serves a flow.
* **A paired approver** (through Callosum, harness `fed-phone:<fp>` or `fed-app:<fp>`)
  registers its keys, approves or refuses use, lists and deletes secrets, and revokes
  grants. Only a phone can deposit keys or secrets.

Fonso secrets are separate from credentials and cannot be addressed by credential ids,
handles, scoped lists, federation reads or transfers. The reserved `kem:secret-deposit:*`
namespace is inaccessible through every credential operation, even with a seeded grant.

Every key set in this section is **closed**. A request missing a required key, or
carrying any key not shown, is refused with `invalid_params`. A reply carries exactly the
keys shown; a key marked `?` is present only in the case the text names. Each example
marked "golden" is checked by the vault's tests (`secret_*_key_sets_match_the_contract`
in `crates/claustrum-daemon/src/secret_contract_tests.rs`): its key set is pinned, the
vault's parser accepts the request, and the vault's real reply has the same key set.
Examples show the unwrapped result; transport responses wrap it in `{"result": …}`.

### Gates and caller matrix

`ck auth secret phone-gate on|off` sends `admin.secret_phone_gate_set {"v":2,"enabled":true|false}`
through the admin-MAC route online or the leased offline applier. `status` reads the same
persisted settings without changing them and prints `member mapping on|off|unreadable` and
`phone setting on|off|unreadable`. A Direct caller without the MAC cannot change it. The
phone setting never changes the member gate.

#### Switch defaults

Six settings decide whether a person's own phone, desktop app and paired computers can use
the vault: `federation.member_mapping`, `secret.phone_mapping`, `secret.desktop_confirm`,
`secret.multi_host`, `secret.local_programs` and `secret.basic_auth`. Each one is on unless
somebody turned it off.

Every reader treats a missing row as off. At each start, before it serves a route, the daemon
writes `"true"` for each of the six that has no row. It writes them all in one transaction,
with one audit row for each: the op and payload hash of the operator's own change, and the
actor `vault`. It never changes a row that exists, whether that says `"true"`, `"false"` or
something unreadable. If the write fails, the vault still starts, those switches stay off, and
the next start tries again. A tool that reads a store before its first start therefore reports
off, and that is true at that moment.

Turning one of the six off stores `"false"` and writes an audit row, even when the row was
missing, so it stays off at every later start.

Cells use these answers. Each refusal is exact: the frame type and the body never vary
with the caller, the gates or the stored state.

* **served**: the operation runs and answers per its own section.
* **NF**: a `Response` frame with the uniform body
  `{"result":{"error":{"code":"not_found","class":"permanent"}}}`, byte-identical to an
  unknown credential.
* **IP**: an `Error` frame `{"code":"invalid_params","message":…}` with no class (§1a).
* **POR**: an `Error` frame, no class, with exactly
  `{"code":"permissions_operator_required","message":"permissions operations need reserved:cingulate or the local operator's direct route"}`.
* **OCR**: the desktop carrier `Error` frame in [§ 20](#20-operatorop--desktop-vault-operations).

The paired-device operations include `secret.phone_keys_register`, `secret.deposit_keys`,
`secret.deposit`, `key.deposit`, `connect.describe`, `secret.approve`,
`secret.list`, `secret.delete` and `secret.revoke_grant`.
`secret.deposit` and `key.deposit` remain phone-only; an app route gets NF on those
two writes, even with both keys registered. `secret.deposit_keys` is a shared read.
For `secret.approve`, `secret.list`, `secret.delete`, `secret.home`,
`access.approve` and `connect.describe`, a non-approver route
without the trusted desktop stamp gets the operator-carrier refusal (OCR) instead
of uniform `not_found` (NF). Phone-gate refusals stay as shown.
"Credential get" is `credential.get` with a valid `handle`;
"scoped get" is `credential.get_scoped` without `enrollment_token`.

Rows name the route principal and, for `reserved:callosum`, the opener harness. Member gate
is `federation.member_mapping`; phone setting is `secret.phone_mapping`. Each is On, Off or
Unreadable (a store read that fails), so every row below covers all nine combinations.

| Caller | Gates | Paired-device ops (see exceptions above) | `secret.use` | `secret.targets` | `permissions.list`, `permissions.revoke` | credential get | scoped get | `connectors.list`, `connectors.watch` | `manage.*` |
|---|---|---|---|---|---|---|---|---|---|
| callosum, `callosum-self` | any | NF | NF | NF | POR | served | served (callosum's grants) | OCR | NF |
| callosum, `fed-phone:<32 lowercase hex>` or `fed-app:<32 lowercase hex>` | member On, phone On | served (paired-device preflight) | NF | NF | POR | IP | NF | served, unless federated scope (POR) | served ([paired-device change checks](#phone-changes-manage)) |
| callosum, `fed-phone:<32 lowercase hex>` or `fed-app:<32 lowercase hex>` | member Off, any phone | NF | NF | NF | POR | served (§14 gate-off residual) | NF | NF | NF |
| callosum, `fed-phone:<32 lowercase hex>` or `fed-app:<32 lowercase hex>` | member On with phone Off or Unreadable; member Unreadable | NF | NF | NF | POR | NF | NF | PAO only for member On, phone Off; otherwise NF | NF |
| callosum, malformed `fed-phone:` or `fed-app:` | member Off | NF | NF | NF | POR | served (§14 gate-off residual) | NF | OCR | NF |
| callosum, malformed `fed-phone:` or `fed-app:` | member On or Unreadable | NF | NF | NF | POR | NF | NF | OCR | NF |
| callosum, `fed-computer:<32 lowercase hex>` | member On | NF | NF | NF | POR | NF (a member channel answers only its federation ops, §14) | NF | OCR | NF |
| callosum, `fed-computer:<32 lowercase hex>` | member Off | NF | NF | NF | POR | served (§14 gate-off residual) | NF | OCR | NF |
| callosum, `fed-computer:<32 lowercase hex>` | member Unreadable | NF | NF | NF | POR | NF | NF | OCR | NF |
| callosum, any other `fed-` harness | member Off | NF | NF | NF | POR | served (§14 gate-off residual) | NF | OCR | NF |
| callosum, any other `fed-` harness | member On or Unreadable | NF | NF | NF | POR | NF | NF | OCR | NF |
| `reserved:aft` | any | NF | served | served | POR | served | served (its grants) | OCR | NF |
| `reserved:cerebellum` | any | NF | served | NF | POR | served | served (its grants) | OCR | NF |
| `reserved:cingulate` | any | NF | NF | NF | served | served | served (its grants) | served | NF |
| unstamped `direct` with the admin MAC | any | NF | NF | NF | served only through `admin.op` (below); a plain call is POR | served | NF (Direct holds no read grant) | OCR | NF |
| unstamped `direct` without the admin MAC | any | NF | NF | NF | POR; `admin.op` is refused | served | NF (Direct holds no read grant) | OCR | NF |
| unstamped `direct` with a Fonso scope | any | NF | NF | NF | POR | served | NF | OCR | NF |
| unstamped `direct` with a flow scope | any | not reached | not reached | not reached | not reached | not reached | not reached | bind refused (`flow_scopes_unsupported`); directly recorded bind gets OCR | not reached |

Gates are read only on `reserved:callosum` routes; every other principal's harness is
ignored. On a phone channel, bearer params (`handle`, `enrollment_token`) are IP even on
a method the channel otherwise refuses, except `permissions.list` and
`permissions.revoke`, which are POR for every caller other than `reserved:cingulate`
whatever their params. `secret.use` is NF for every caller other than the two senders,
before its params are read, so a non-sender cannot learn the grammar. `secret.targets`
is the same for every caller other than `reserved:aft`.
`secret_caller_gate_and_op_matrix_matches_the_wire_contract` drives the existing secret,
permission, credential and `manage.*` columns through the real route dispatcher, and a
`fed-app:` caller under every gate combination through the `manage.*` column. The connectors
column is driven by `connectors_admission_matrix_uses_real_binds_and_route_dispatch`.
**PAO** is a `Response` with
`{"result":{"error":{"code":"phone_access_off","class":"permanent"}}}`.
For connectors, a federated scope on a valid phone carrier is always POR, before
gates. The desktop uses the stamp described in § 20; a different app stamp does not
admit it.

The operator uses the existing `admin.challenge` / `admin.op` MAC transcript for
permissions operations: the authenticated `op_body` is
`{"op":"permissions.list","v":1,"agent_id":"optional-agent-id"}` (omit `agent_id`
to list all), or `{"op":"permissions.revoke","v":1,"id":"grant-id"}`.
Only the wrapper admits Direct. Plain `permissions.list {agent_id?}` and
`permissions.revoke {id}` keep the `permissions/v1` provider shapes (pinned by the
vendored vectors in `crates/credentials-module/tests/vectors/permissions-v1/`) and admit
only `reserved:cingulate`.

#### Local-program permissions rows

Live sudo releases and SSH signing grants are included in `permissions.list`,
including replies filtered by Fonso when their stored `agent_id` matches. They use the
existing secret-grant row shape: holder `agent` or `worker` with `scope_ref`, the
secret name or signing-key id as `subject_label`, and the stored `card_ref`,
`granted_at_ms` and `expires_at_ms`. Known Fonso ids appear on the row and holder.
No command line, secret material or SSH signing data is projected.

The scope tokens are `local_sudo` and `local_ssh_sign`. Readers treat `scope` as
opaque: retain unfamiliar tokens, show `scope_label`, and revoke by `id` as for
other grants. Labels describe the approved target and duration, for example
`run sudo as root on this computer, once` or
`sign SSH logins to git@github.com, port 22, with key SHA256:<fingerprint>, for this session`.
The SSH fingerprint is the vault-authored fingerprint retained from the approval,
not one supplied by the calling program. Once grants disappear after use or expiry;
revocation removes the grant and prevents its next release or signature. The local
approval options (`once`, and SSH's `hour` and `session`) are not danger options,
so these rows omit `group`.

The producer-generated pair is published in
`crates/credentials-core/tests/vectors/permissions-local-grants-v1.json`, with its
companion `permissions-local-grants-v1.SHA256SUMS`. Regenerate it on Linux with
`CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features
credentials-core/test-support
permissions_local_grants_dispatcher_pins_real_approval_samples -- --nocapture`.
The existing credential-grant permissions corpus remains byte-identical.

#### Credential-grant permissions rows

An unfiltered `permissions.list {}` also lists the vault's credential grants for
supervised modules and enrolled programs. These rows have no top-level `agent_id`,
no `holder.agent_id`, and no `expires_at_ms`. Like flow grants, they are absent from
every `permissions.list {agent_id}` reply. The plain route
admits only `reserved:cingulate`; the operator uses the authenticated admin wrapper.

Each stored selector/operation grant is one row:

```json
{"id":"cg_<opaque-digest>","holder":{"kind":"module","module_id":"broca"},"module":"claustrum","subject_label":"Model provider logins and keys","scope":"read","scope_label":"can read the secrets of 37 credentials in this group","granted_at_ms":1800000000000}
```

A `reserved:<id>` principal becomes `holder: {kind: "module", module_id: "<id>"}`;
an `enrolled:<name>` principal becomes `holder: {kind: "enrolled", name: "<name>"}`.
When that enrollment has a display name, its holder also includes
`"label":"<display name>"`; otherwise the `label` key is absent. When none was set,
the label may come from a fixed table of CortexKit plugin names. Module holders
never receive a vault label: apps get module names from the module's catalog entry.
Neither holder includes its principal prefix. Other principal kinds are not listed.
The `scope` is the stored operation: `read`, `list`, `sign`, `open`, `seal`,
`deposit`, `account_token`, `policy_token`, `installation_token`, or `account_identity`. The timestamp is
the grant's creation time.

A module's row has the member `removal_note` when the module's last presented
[declared grants](#22-declared-grants-for-first-party-modules) hold the same selector and
operation: `"removal_note":"Nothing stops working: the same permission is built in."`. An app
shows the text, unchanged, in the question before it removes the row. Without the member the
vault doesn't know what stops, and the app uses its own words. The text can change; don't
compare it.

The `subject_label` describes the selector without a reach count. An exact selector
uses the credential id. Audience grants for `account_token` use
`CortexKit account tokens for <audience>`; `account_identity` uses
`This computer's CortexKit account`. Category labels are:

| Category | Subject label |
| --- | --- |
| `llm-provider` | Model provider logins and keys |
| `llm-gateway` | Company AI gateway keys |
| `web-search` | Web search keys |
| `media-provider` | Speech and media keys |
| `embedding-provider` | Embedding model keys |
| `connector` | Connector sign-ins |
| `browser-session` | Browser sign-ins |
| `github-app-native` | GitHub App keys |
| `anthropic-native` | Claude logins |
| `openai-native` | ChatGPT logins |
| `antigravity-native` | Antigravity logins |
| Any other category | Credentials in the &lt;name&gt; group |

The provider supplies the complete `scope_label`; apps display it unchanged. It
distinguishes reading secrets from listing accounts and plans without secrets,
signing, encrypting or decrypting messages, storing browser sign-ins, and getting
CortexKit account tokens. For `policy_token`, the label is `can get GitHub tokens limited to
what you allowed this bot`. Category scope labels include the number of credentials
reached now, using the same credential/category membership as `ck auth grants`. Adding or
removing a category member changes that count, not the id or subject label. No row
contains secret or token material. All permission rows are sorted by id.

Credential-grant ids are `cg_` followed by lowercase SHA-256 hex. The digest input
is `claustrum-credential-permission/v1\0` followed by the UTF-8 principal kind,
principal id, selector kind, selector and operation, each prefixed by its unsigned
64-bit big-endian byte length. This namespace is separate from secret-grant ids.
The id is deterministic and stable while the identifying columns are unchanged.

Exact grants whose selector starts with `signing:` or `kem:` are never listed or
revocable through permissions: these vault-held runtime keys are not safe to
revoke from the apps. The same holds for an exact grant on a stored secret that
carries the `module-runtime` category, which an operator sets on a secret a module
needs in order to run at all, such as `opaque:broca-deployment:1`
(`ck auth set-category <id> --add module-runtime`). `permissions.revoke {id}` resolves a visible credential
grant and deletes exactly that selector/operation tuple in one transaction guarded
by the vault's writer lease,
using the same `grant_revoke` audit record and grant-generation update as
`ck auth revoke-grant`. Success is `{"outcome":"revoked"}`. Unknown, already-revoked,
and excluded ids return `{"outcome":"not_found"}` without adding an audit entry or
changing the audit chain's final hash.
Existing secret-grant and flow-grant revocation is unchanged.

Published samples, emitted through the real dispatcher, are in the file below.
They include an exact grant whose `subject_label` is one long credential id, so
the apps can check how a long label wraps on screen:
`crates/credentials-core/tests/vectors/permissions-credential-grants-v1.json`.
Regenerate them with
`CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --lib --features credentials-core/test-support permissions_credential_grants_dispatcher_lists_and_pins_samples`.

#### Fleet-grant permissions rows

**Deploy readers first.** Before deploying a vault build that lists `fleet`
rows, deploy Cingulate 0.45.x with its fleet-row reader and its `operator.confirm`
check before forwarding a `this_computer` revoke. Policy mode does not turn
off listing or local revocation.

`permissions.list {agent_id?}` adds one `permissions/v1` row per `row_key` in
the current fleet's inventory. A `(grant_id, row_key)` is in the inventory if
the grant is accepted for the current fleet, has not expired or been superseded
through `replaces`, and the pair still has a guard action after verified
cancellations and local removals. The inventory ignores the fleet pause, during which no
fleet grant is in effect, for example after a restore until Connected Devices has delivered
everything again. Then every `fleet:` row, a secret's too, has the member
`"problem": {"reason": "catching_up", "text": "Doesn't count yet: this computer is still
catching up with your other computers. Until then, requests wait."}`. On a computer that was
[removed from the account](#a-computer-that-was-removed-from-the-account) it is instead
`"problem": {"reason": "computer_removed", "text": "Doesn't count: it was given for a
CortexKit account that this computer isn't in any more."}`, also while the fleet is paused.
In fleet mode the same removal notice appears on temporary secret and local program permissions.
A row with a `problem` can still be removed. Listing writes
no record answer or report state and sends no reports.

When several grants contribute to a row, the latest accepted grant is primary;
the greatest `grant_id` breaks ties. Replacement can change the primary without
changing the row `id`. The fields are:

| Field | Value |
|---|---|
| `module`, `scope` | `claustrum`, `fleet-grant` |
| `id` | `fleet:` followed by the `row_key`; use the returned id to revoke |
| `holder`, `agent_id` | `{kind: "agent", agent_id}` and the same top-level `agent_id`, decoded from the primary's stored holder; the optional filter matches this id |
| `subject_label` | `<bot name> in <owner>/<repository>`, for example `example-one-alfonso in example-org/demo`. The bot name is the slug of the one active GitHub App with the row's app id. The repository comes from the stored resource key. If there is no valid name (see [Display names on grant cards](#display-names-on-grant-cards)), the label is only the repository |
| `scope_label` | Group and remaining action labels as described below, joined with `, ` |
| `granted_at_ms`, `expires_at_ms` | The primary's stored acceptance time and expiry in Unix milliseconds; `expires_at_ms` is absent if there is no expiry |
| `fleet` | `{grant_id, record_digest, row_key, computers}` from the primary; `computers` is a sorted array of machine-id strings |

Fleet rows have no `card_ref`. The provider's `computers` array is not the
enriched list of per-computer statuses that Cingulate serves to its readers.
If any contributing grant row names a group, show the labels of named groups
whose entire member set survives across all contributing grants, in the order
Read, Change, Send, Cancel and repeat test runs. Then show the labels of surviving actions not covered by
those groups, ordered by action id and deduplicated. A fully migrated row reads
`Read, Change, Send`. If one Send member is removed, show the remaining Send
action labels instead of `Send`, unless another grant still covers that member.
If one Read member is removed, the [fallback action](#fallback-kind) is not in
effect either, so its label is missing, too.
If no contributing row names a group, only action labels appear, even if they
cover a whole group. If no pair survives, the row is absent. Neither grouping
nor the choice of labels changes the row id or the primary grant.

##### The row for starting test runs

`Start test runs and releases` never appears in the label above. While any grant gives a bot
this permission in a repository, the list has a second row for it, so that a person can
remove it alone:

- `id` is `fleet:<row_key>#github.group.start_runs`. A row key can't contain `#`.
- `scope_label` is `Start test runs and releases`.
- `granted_at_ms` and `expires_at_ms` come from the latest accepted grant that gives this
  permission. The main row takes its own from the latest accepted grant that gives an action
  on the main row.
- There is no `fleet` member, so Approvals offers no removal on all computers for it.

All other fields are those of the main row. `permissions.revoke` with this id takes only this
permission out of every grant that gives it, on this computer. Each signed removal then cancels
`{grant_id, row_key, action_id: "github.actions.workflow.dispatch"}`: the evaluator compares
`action_id` with the actions of the expanded groups, so it names the group's one action and
not the group. Removing the main row on this computer removes all its separate rows here too.

Removing the row for starting is also a no to being asked: `manifest.propose_groups` doesn't
offer it again for this bot and repository. To allow it after all, a person removes the bot's
main row and approves the card for that repository that follows.

Producer samples, for removals by call and by event:
[`crates/credentials-module/tests/fixtures/permissions-start-row-v1/`](../crates/credentials-module/tests/fixtures/permissions-start-row-v1/).

##### The row for deleting comments

`fleet:<row_key>#github.group.delete_comments` is a separate row for the bot's
permission to delete harmful comments from strangers. It has its own acceptance
time and no `fleet` member, like the row for starting test runs. With both actions
in the group, `scope_label` is `Delete harmful comments from strangers`. If only one
action remains, the label names only that action. `subject_label` names the repository.

Removing this row ends `comment_delete` and `review_comment_delete` in every
grant covered by the removal. The vault records a removal per granted action
in one transaction. Other actions stay in effect. The vault remembers the refusal
for this group only. [Examples for a direct call and a queued event](../crates/credentials-module/tests/fixtures/permissions-delete-comments-v1/).

##### The row for labeling issues

`fleet:<row_key>#github.group.label_issues` has its own acceptance time and no
`fleet` member. The group label is `Set labels on other people's issues`.
Revoking this row cancels only `issue_label`. It does not change the bot's
permission to edit its own issues or to delete comments.

`applied_and_replacement_permissions_rows_keep_the_same_id` in
[`inventory_tests.rs`](../crates/credentials-core/src/fleet_record_guard/inventory_tests.rs)
pins the provider rows for both an applied grant and its replacement.

Producer samples: [`crates/credentials-module/tests/fixtures/fleet-revoke-v1/`](../crates/credentials-module/tests/fixtures/fleet-revoke-v1/), regenerate with `CK_EMIT_FLEET_REVOKE_VECTORS=1 cargo test --locked -p claustrum-daemon --lib --features credentials-core/test-support fleet_revoke_producer_samples_are_pinned`.
See also the [group rendering samples](../crates/credentials-module/tests/fixtures/bot-grants-switch-v1/#cases).

##### Secret subjects

After a vault switches to fleet permissions, `permissions.list` also lists this
computer's accepted fleet secret grants as `fleet:` rows. A grant is listed while
it still allows use here: it is not replaced or expired, and no verified
cancellation or local removal has taken it out. Inert copies this vault keeps of
grants for other computers are never listed. Before the switch, and on a store
without the secret permission tables, no secret `fleet:` row is listed, and
`permissions.list` and `permissions.revoke` reply exactly as before. Local `once`
and `session` grants, which the vault settles itself, keep their secret-grant row
shape, including the `local_sudo` and `local_ssh_sign` scopes. A fleet secret
grant is never a local-program grant: preparation refuses a local-program scope
and delivery refuses a record that signs one.

There is one row per `row_key`. When several live grants carry the same row key,
the latest accepted grant is primary, and the greatest `grant_id` breaks ties.
Every field is decoded from the primary's stored record, never from the row key:

| Field | Value |
|---|---|
| `module` | `claustrum` |
| `id` | `fleet:` followed by the `row_key`. A head-only grant and a with-workers grant for the same secret have different row keys, so they are two rows with two ids |
| `holder`, `agent_id` | An agent-held row has `{kind: "agent", agent_id, workers}`. `workers` is always present: `false` covers only that head, `true` also covers its workers. The top-level `agent_id` is that head, so `permissions.list {agent_id}` returns both coverages. A flow row has today's flow holder `{kind: "flow", flow_id, flow_version, flow_install_id}` and no `agent_id`. Like other flow rows, it is absent from every `permissions.list {agent_id}` reply |
| `subject_label` | The secret's name, or for an automation's saved key the key id |
| `scope` | `api_key` or `site_login`, as on today's secret rows |
| `scope_label` | Today's secret-row label for the signed destination: `use <name> on <host><path>` (rules joined with `, `) or `fill <name> on <origin>` (origins joined with `, `). A saved key reads `use <key id> on <host><path>`. A login's permission that also covers [signing in](#signing-in-with-a-saved-login) reads `sign in to <origin> with <name>`, several origins joined with commas and a last `and`; it is enough that one of the grants behind the row covers that |
| `methods` | Present on a flow's API-key row that signs a method list |
| `granted_at_ms`, `expires_at_ms` | The primary's stored acceptance time and expiry in Unix milliseconds; `expires_at_ms` is absent if there is no expiry |
| `fleet` | `{grant_id, record_digest, row_key, computers}` from the primary, as on bot rows |

```json
{"id":"fleet:agent+workers:agent_example_a|secret:search-key|*","holder":{"kind":"agent","agent_id":"agent_example_a","workers":true},"agent_id":"agent_example_a","module":"claustrum","subject_label":"search-key","scope":"api_key","scope_label":"use search-key on api.search.test/v1","granted_at_ms":1700000001000,"fleet":{"grant_id":"00000000000000000000000000000020","record_digest":"c56f48ae128b7b4d0a2bc3fc54b3794bb91b96b6540346d097e2dd1f09303bd2","row_key":"agent+workers:agent_example_a|secret:search-key|*","computers":["0000000000000000000000000000000a"]}}
```

Bot rows and secret rows share the `fleet:` id space and are listed together,
sorted by id. `permissions.revoke {id: "fleet:<row_key>"}` on a secret row takes
the vault's signed secret removal, the same path as removing the grant by its id.
In one transaction, every live secret grant of this computer that carries that
row key stops serving here, and one whole-grant revoke for each is queued for
Connected Devices to sign. A fleet secret grant always has exactly one row, so
this removes exactly the listed coverage; a sibling row, such as the
with-workers row of the same secret, stays in effect. The reply uses today's
outcomes: `revoked`, then `not_found` while the row is absent. A row id that only
an inert copy carries returns `not_found`. Any other `fleet:` id is revoked as a
bot row, unchanged.

Producer samples: [`crates/credentials-module/tests/fixtures/permissions-secret-fleet-v1/`](../crates/credentials-module/tests/fixtures/permissions-secret-fleet-v1/), regenerate with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --lib --features credentials-core/test-support permissions_secret_fleet_samples_are_pinned`.

#### Revoking a fleet row on this computer

After `operator.confirm`, Cingulate's `this_computer` path sends the provider
`permissions.revoke {id}`; `scope` and `targets` belong to Cingulate's own
envelope, not the provider call. The vault rechecks the id against the inventory
inside the write transaction. No matching pair returns `outcome: "not_found"`
and creates no intent. Otherwise one commit locally removes every inventory
pair for that row key and stores one revoke intent per pair. A bot can have several
grants for one repository, and all of them end. The row disappears
from the list and the guard's effective set at once; a sibling row of the same
grant stays in effect if otherwise eligible. `outcome: "revoked"` means the
local commit succeeded, not that any signature or carrier acknowledgement has
arrived. Repeating the request while the row is absent returns `not_found`.

Each intent fixes a new record id, the target pair, the current fleet id, the
machine id if known, and `issued_at_ms` at commit. Its `fleet-revoke/v1` record has
issuer `claustrum`, `computers` containing only that machine id, and cancels
exactly the target pair. The vault stores the canonical record bytes and digest
when it builds the record using `cortexkit-fleet-records` 0.2.0.

- **`unbuilt`:** The machine id was unknown at commit. The intent binds to the
  first machine id the vault learns and builds the record with its original id
  and time.
- **`unsent`:** The record is built but not acknowledged. For its current fleet
  and machine, the vault sends `callosum.fleet_revoke_sign {record}` at startup,
  when the local route comes up, and after backoff on a transient failure.
  `record` is an object, not base64url. `fed_not_ready`, `fed_not_authorized`,
  connection loss, a lost reply and a mismatched reply id are retryable. Retries
  reuse identical bytes and keep the local removal.
- **`accepted`:** Connected Devices replied `{queued: true, record_id}` with
  the intent's id. A queue acknowledgement is not a signature.
- **`signed`:** A verified matching signed container completed the intent on
  delivery, not on signing. The intent never leaves this state.
- **`refused`:** The vault stops submitting the intent. `fed_bad_request` keeps
  the local removal. A fleet change refuses the previous fleet's `unbuilt`,
  `unsent` and `accepted` intents in the same commit, keeping their removals.
  A mismatched bound machine id refuses the intent without sending it and drops
  a direct-only local removal. A durable application's narrowing is retained.

Local removals and pauses do not change the reported record answer. See
[Fleet record signing](#fleet-record-signing-fleet-record-signv1) and
[Pause after recovery and adoption](#pause-after-recovery-and-adoption).

`this_computer_revoke_replays_served_fixture_and_retries_identically` in
[`callosum_fleet/tests.rs`](../crates/claustrum-daemon/src/callosum_fleet/tests.rs)
pins the provider request, reply and outbound retry by replaying the
`this_computer` path from Cingulate's
[served revoke sample](../crates/credentials-module/tests/fixtures/cingulate/served-revoke-this-computer.json).

Producer samples: [`crates/credentials-module/tests/fixtures/fleet-revoke-v1/`](../crates/credentials-module/tests/fixtures/fleet-revoke-v1/), regenerate with `CK_EMIT_FLEET_REVOKE_VECTORS=1 cargo test --locked -p claustrum-daemon --lib --features credentials-core/test-support fleet_revoke_producer_samples_are_pinned`.

#### Durable grant revocation (`grant-revoke/v1`)

This is the vault side of Cingulate's `docs/contracts/grant-revoke-v1.md`.
The vault advertises `grant-revoke/v1` and `grant-revoke-fleet/v1`, so it takes
both scopes. A vault without the second takes only `this_computer`; Approvals then
answers a removal on all computers with `scope_unsupported`. Direct provider `permissions.revoke {id}` is unchanged: it removes the
current row by ID, without a request timestamp or these event fields.
When Approvals has accepted a durable revoke but its direct call cannot settle
it, Approvals can answer `pending` and show `revoke_pending:{requested_at_ms}`
in its listing. Neither member is added to the vault's direct provider replies.

| Event | Subject | Durable and literal filter |
|---|---|---|
| Request from Approvals | `ck.{acct}.event.cingulate.grant_revoke.v1.claustrum` | `m_claustrum_revokes`, `event.cingulate.grant_revoke.v1.claustrum` |
| Confirmation from the vault | `ck.{acct}.event.claustrum.grant_revoke_applied.v1.cingulate` | `m_cingulate_revokes`, `event.claustrum.grant_revoke_applied.v1.cingulate` |

`acct` is the canonical authenticated local bus box account, not the signed-in
person, the shared hub, or an account inferred from the request. The vault only
binds to its pre-provisioned durable. Cingulate is the only authorized request
publisher. This is not a callable vault route.

```json
{"revoke_id":"rvk_sample","module":"claustrum","grant_id":"cg_sample","granted_at_ms":1000000,"requested_at_ms":1500000}
```

| Request member | Meaning |
|---|---|
| `revoke_id` | Opaque ASCII string of 1–64 bytes. Never parse it or reuse it for another request. A republish preserves it. |
| `module`, `grant_id` | The provider module and the row's listed `permissions/v1` ID. For a reviewed fleet request, this ID is still `fleet:<row_key>`, not the underlying signed grant ID. |
| `requested_at_ms` | Approvals' local Unix-millisecond timestamp when it accepted the revoke. |
| `granted_at_ms` | Optional, informational timestamp from the last listing. It is not used to select the grant to remove. |
| `check` | Optional `"device"`, meaning the person passed Approvals' device check. A checked request may upgrade an unchecked copy under the same ID; it cannot downgrade. |
| `fleet` | Optional `{"scope":"all_computers","grant_id":"<32 lowercase hex>","row_key":"<derived row key>"}`. Omit for a this-computer request. It targets the reviewed pair and, on a bot's row, also an earlier grant of the same row, issued before the removal was asked for. The member carries no fleet identity. |

Optional members are omitted, not `null`. Unknown scope, mismatched provider
ID and reviewed row key, unauthorized subject, malformed data, and reuse of a
revoke ID for a different request are invalid. They receive no confirmation or
acknowledgement. A valid authenticated request for the wrong module does not
mutate a grant and confirms `not_found` without fleet metadata.

Application serializes with grant writes. A local row absent or structurally
excluded from revocation is `not_found`. A still-stored local row is compared
even if expired and omitted from today's list: at or before `requested_at_ms` it
is removed (`revoked`); strictly later it is kept (`kept_regranted`). A copied
local row uses the earlier of recorded and local copy time. For a local request
with a `fleet:` ID, the vault compares each effective pair's local acceptance
time, not the listed primary's time. It narrows every effective pair at or before
the cutoff; newer pairs survive. Only newer pairs gives `kept_regranted`, and
no effective pair gives `not_found`. With the id of the
[row for starting](#the-row-for-starting-test-runs), the pairs are those that give this
permission, and only this permission is taken out of them. There is no wildcard suppression for a
pair the local request could not identify, and no fleet metadata in the reply.

For `all_computers`, an eligible match is an accepted pair in the current fleet
listing this machine, not expired, superseded or conclusively cancelled. A local
narrowing alone does not make it ineligible. Paused and display-ineligible
pairs are not treated as absent just because they cannot presently serve.

| Reviewed pair | Outcome and fleet metadata |
|---|---|
| No eligible match | `kept_regranted` if another effective pair remains under the row key, otherwise `not_found`; no fleet metadata. |
| Eligible | Narrow only the reviewed pair. `revoked` if it was effective, `not_found` if it was already narrowed. Include exactly one of `fleet_revoke` or `fleet_error`. |

Its acceptance time doesn't matter: a signed grant is never given again under the same id. A
vault before v0.7.0 answered `kept_regranted` for a grant accepted strictly after the request,
which also happened when the computer's clock had been ahead.

A bot's row stands for several grants, and the request names only one of them. So these
outcomes hold for a bot's row only while no other grant of the row was accepted at or before
the request. If there are such grants, the vault ends them together with the named one:
`revoked`, whether or not the named grant is still here. One signed removal has one entry in
`cancels`, `{grant_id, row_key}`, for each grant that it ends, and `fleet_revoke` names it. If
one of these grants lists several computers, `fleet_error` is `unsupported_targets`. Both
members are absent only when nothing was signed, because none of the grants lists this
computer. A grant accepted after the removal was asked for stays.

In the first case, exact matching records already accepted here are narrowed without
queueing anything. If there is no matching accepted
record (including held-only and not-yet-delivered pairs), a stored suppression
marker covers the exact pair, bound to the authoritative reviewed fleet if
known, otherwise to its first verified matching fleet in this store. The marker
applies at acceptance and does not change the confirmation. The vault never
cancels a sibling row, queues a reviewed revoke for another machine, or widens the
signed scope. A corrupt persisted record or intent is not absence; the delivery
is invalid and stays outstanding. A missing machine ID leaves a reviewed
application or a local `fleet:` application with candidate pairs unapplied.

```json
{"revoke_id":"rvk_sample","grant_id":"cg_sample","outcome":"revoked","applied_at_ms":1500200}
```

The confirmation repeats the top-level provider `grant_id`. `applied_at_ms` is
the time of the original application, not the time of signing, publishing or
redelivery. `fleet_revoke`, when present, is `{"id":"<32 lowercase hex>","digest":"<64 lowercase hex>"}`.
It confirms local outbox admission, not signing, remote delivery or remote
success. An obsolete fleet's outbox may be lost. `fleet_error:{code}` is terminal,
available only for `all_computers` with outcome `revoked` or `not_found`, and
never accompanies `fleet_revoke`. It means the local narrowing stands, there is
no confirmed removal reference, and the vault will not retry that submission.
Codes are lowercase ASCII letters, digits or underscores, 1–64 bytes; the vault
emits the following five:

| `fleet_error.code` | Meaning |
|---|---|
| `unsupported_targets` | The reviewed scope lists this machine and others; no broader or narrower record is queued. |
| `signer_refused` | Callosum definitively refused with `fed_bad_request`, with no matching queue or signed-delivery proof. |
| `machine_changed` | The submission's bound machine changed before confirmation and there is no proof. |
| `fleet_changed` | The submission's bound fleet changed before confirmation and there is no proof. |
| `recovery_reset` | Recovery abandoned a submission with neither proof nor a recorded terminal cause. It is not proof of non-delivery. |

Matching proof takes precedence over failure. Without proof the first recorded
terminal cause wins; if machine and fleet change are observed together,
`fleet_changed` wins. A lost or ambiguous queue reply alone is retried using the
same stored intent. Recovery and account changes never reissue an old intent
under another identity or in another fleet.

The vault commits before publishing, and acknowledges only after a correlated
publish receipt (an exact duplicate receipt also qualifies). A redelivery
replays the committed confirmation and its stable publish ID on the original
box account, without repeating application. A device-check upgrade can advance
the confirmation to a different generation with its own bytes and publish ID;
an earlier generation's receipt cannot settle it. The vault serves no denials
("Don't allow" rows) and never answers `check_required`; if it ever does, a
later event carrying `check:"device"` may reuse the ID and must be applied
instead of replaying the stored `check_required`. Cingulate defines
`save_unconfirmed` as a direct reply from holders that wait for work already
allowed by the grant to end; the vault does not send that reply, and it is not
a confirmation outcome. See the [startup and placement rules](operator-runbook.md#delayed-grant-revocations).

##### Startup rule without Message Bus

Gated grants wait for the local durable to drain unless one successful
supervisor `catalog.list` reply proves all three facts: top-level
`catalog_complete` is the boolean `true`, no `ckbus` entry is listed in any
state, and no `cingulate` entry is listed or the listed Approvals advertises
`grant-revoke-without-bus/v1`. The facts cannot be combined from separate
replies. A failed read, a partial catalog during startup or reload, unknown
Approvals capabilities, or a missing or non-boolean flag is not proof of
absence. An older supervisor that omits `catalog_complete` cannot open the
barrier without a drain. A failed bus connection is not proof either.

The vault keeps checking with bounded backoff. When Message Bus appears, the
reader attaches normally and processes waiting removals. Readiness from an
authoritative bus absence has no box account: the first authenticated binding
does not close the barrier, but a subsequent change of account requires a fresh
drain unless the supervisor proves bus absence again while the barrier is
closed. Startup readiness is not persisted. A removal already pending when
Message Bus is uninstalled remains visible as pending in Approvals and does not
hold a barrier that opens under this rule.

Producer samples: [`crates/credentials-module/tests/fixtures/grant-revoke-v1/`](../crates/credentials-module/tests/fixtures/grant-revoke-v1/).

### Secret home: one vault holds every Fonso secret

One vault holds every Fonso secret, every grant and every flow grant for the account.
Other computers hold none. A vault knows where the secrets live through the
`secrets.home_member` setting, set by an operator (`ck auth secret home set <member-id>|self`, `ck auth secret home show`). `set self` stores the literal `self`, never a copy of the
self id, so a later `ck auth federation self` change cannot turn a home into a remote.
`set <member-id>` is checked against callosum's pairing the same way `ck auth federation
self` checks the self member, except that a member id equal to the live self id is stored
as `self` without a pairing lookup.
Each secret call resolves the vault's role from the setting and the live federation self id:

| setting | role | local secret ops | inbound `federation.secret_*` | `secret.home` reply |
|---|---|---|---|---|
| unset | single | served locally, exactly as today | `not_found` | `{"home":true,"home_member_id":null}` |
| `self` | home | served locally | served (see §14); needs the self id | `{"home":true,"home_member_id":<self id or null>}` |
| a member id ≠ self id | remote | sender ops forwarded; phone ops, desktop list and delete, and `admin.secret_put` refused `secret_home_elsewhere` (in fleet mode served locally; see below) | `not_found` | `{"home":false,"home_member_id":"<home id>"}` |
| a member id with self id absent or equal to it, or store unreadable | — | `remote_setup_incomplete` (permanent; `remedy_member` names this vault only when its self id is known) or `store_error` (transient) | same | same refusal |

Unset keeps every existing behaviour and golden vector byte for byte. On a remote-role vault
nothing local is created: `ck auth secret delete`, `revoke-grant`, `list` and `grants` stay
allowed, so leftover state can be inspected and cleaned up.

**Fleet mode.** A vault that has switched to fleet permissions has no secrets home, so
`secret.home` answers `{"home":true,"home_member_id":null,"mode":"fleet"}` on every
computer. Whatever `secrets.home_member` names, such a vault serves every operation
itself. The setting no longer counts, so `secret_home_elsewhere`,
`remote_setup_incomplete` and an unreadable setting refuse none of them:

- the phone Secrets page: `secret.phone_keys_register`, `secret.deposit_keys`,
  `secret.deposit`, `key.deposit`, `secret.list`, and `connect.describe` (the Budgets
  labels). A secret or key added on any computer is stored there, and the secret sync
  copies it to the others;
- the trusted desktop's `secret.list`;
- plugin access: `access.approve` on paired approver routes, on the confirmed desktop
  (single envelopes and batch `access` items), and the
  access request cards behind it (`operator.request` files them, keeps them open and
  resends them on this vault);
- deletes and grant removals: the `secret.delete` statement and commit (phone and
  desktop) and `secret.revoke_grant`;
- `admin.secret_put`, so a secret can be saved in the terminal and in the desktop app of
  every computer;
- `secret.approve` (phone and confirmed desktop) and the recovery file for a passkey
  (the request from `ck auth recovery-key` and `recovery.passkey_seal_phone`). Before v0.7.0 a vault refused these and `admin.secret_put`
  when the setting named another computer.

Each operation reads the mode in the same transaction as its work. A vault still in
forwarded mode answers exactly as the table above says.

`secret.home` is a phone-callable query with the same caller admission as `secret.list`:
it needs a current pairing from callosum but no registered phone keys, because the phone
asks it to learn which vault to register with. The trusted desktop route (stamped by
the daemon as `operator_app = alfonso-desktop`) may call it without a pairing and gets
the same role fields and setup refusals, plus `desktop_approval` on successful replies.
Other direct routes get the desktop carrier refusal in § 20.
It is never on the member allowlist. Request `{}` (any params other than an empty
object are refused with `invalid_params` on an admitted route):

<!-- golden:home.request -->
```json
{}
```

Phone reply `{home, home_member_id}` per the role table above:

<!-- golden:home.result.single -->
```json
{"home":true,"home_member_id":null}
```

<!-- golden:home.result.home -->
```json
{"home":true,"home_member_id":"fed-computer:22222222222222222222222222222222"}
```

<!-- golden:home.result.remote -->
```json
{"home":false,"home_member_id":"fed-computer:44444444444444444444444444444444"}
```

Only the trusted desktop reply adds `desktop_approval`, an object with `mode` and
`device_fingerprint`. The confirmation switch and the vault's own federation member ID
are read from one snapshot:

| `mode` | When reported | `device_fingerprint` |
| --- | --- | --- |
| `confirm` | `secret.desktop_confirm` is on and the vault has a usable self member | The 32 hex characters after `fed-computer:` in `federation.self_member` |
| `off` | `secret.desktop_confirm` is off, or on without a usable self member | `null` |

The all-zero fingerprint is reserved and cannot identify a confirmed
desktop. The reported mode describes the queried vault even when `home` is `false`;
an approval sent there on an enabled path still gets `secret_home_elsewhere`, unless
the vault is in fleet mode (see above).
The phone reply does not include `desktop_approval`.

A role that cannot decide answers the same refusal every other phone op gets on that vault,
so the phone never mistakes a broken setup for an answer: `remote_setup_incomplete` with
`remedy_member` naming this vault when its self id is known, otherwise without one, and
`store_error` when the setting is unreadable.

In forwarded mode, on a remote-role vault the seven phone operations refuse with the home
named, before any registration check or state write, so a stray phone profile cannot split
the Secrets page:

<!-- golden:home.refused.elsewhere -->
```json
{"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":"fed-computer:44444444444444444444444444444444"}}
```

`admin.secret_put` (online and offline `ck auth secret put`) refuses the same body there.
A remote-role vault holds no secrets it uses, so setting `self` or clearing the setting is
always allowed. Setting another member is refused while this vault holds any Fonso secret,
grant, flow grant or pending request: the counts that block the change are part of the
refusal (`secret_home_not_empty` with `agent_secrets`, `grants`, `flow_grants` and
`pending_requests`), and the count and the write share one transaction, so a concurrent put
either commits first and is counted, or runs after and is refused itself.

A member computer forwards only with the home's permission: a selector-free `secret_use`
member grant on the home (`ck auth member grant --member <m> --operation secret_use`), recorded
under the member's current pairing id like `transfer_deliver`, so re-pairing cancels it.
Without it the home refuses every forwarded call from that member with the uniform
`not_found`. Storing it needs no selector: `secret_use` with an exact or category selector
is refused.

`secret_contract_tests.rs` (`secret_home_request_and_replies_match_the_contract`) pins the
request and reply key sets, drives the real phone parser and the real store through every
role row and the elsewhere refusal, and checks the refused ops write nothing.

The pinned samples for the phone app's Secrets page are
`crates/credentials-module/tests/vectors/secret-home-v2.json`: six cases, each with its
request (`method`, `params`) and the exact reply bytes as `reply_b64url` with their
`reply_sha256`, covering the unset, `self` and remote rows above, a `secret.list` refused
`secret_home_elsewhere` on the remote vault, the setup refusal, and the carrier
`Error` frame returned when an ordinary principal calls `secret.home`. The five
phone cases are unchanged from the frozen `secret-home-v1.json`.
`secret_home_vectors_tests.rs` (`secret_home_ckios_vectors_are_emitted_by_vault_code_and_pinned`)
regenerates them on every run, through the phone channel's own serve function with a
fixed pairing answer and through the real route dispatch for the non-phone refusal, and
`CK_EMIT_SECRET_VECTORS=1` rewrites the file.

The separate desktop samples in
`crates/credentials-module/tests/vectors/secret-home-desktop-v1/` record the same role
answers and setup refusal, the `invalid_params` Error frame, and the carrier Error frame
for an unstamped direct route. The v1.1 samples include `desktop_approval` on successful
replies, with one sample per mode; the `secret-home-desktop-v1` tag retains the original
samples. The desktop sample tests record them through the real route handler with
`CK_EMIT_SECRET_VECTORS=1`.

### Ordered paired-device preflight and transaction admission

The vault declares `peer-build/v1`. On `route.bind`, the daemon stamps
`peer_build: "production"` only for Callosum sessions whose production app build
passed Callosum's platform attestation (Apple App Attest for the iPhone app; an
Android app needs Callosum's Android counterpart). The vault records this fact per
route, never per phone
fingerprint. An absent mark, `null`, or any value other than exactly `"production"`
is unmarked; an invalid present value also produces one warning at bind.

Before request grammar, pairing lookup or signed-envelope parsing, an unmarked
phone route receives permanent `phone_not_attested` for
`secret.phone_keys_register`, `secret.approve` (Fonso and flow), and
`secret.delete` (both the statement request and signed commit). These refusals
write nothing, including pairing observations,
diagnostics and audit rows. A valid signature from an already registered key does
not replace the route mark, and a second route from the same fingerprint needs
its own mark.

A `fed-app:` route does not use the phone's build mark. Callosum records
`approval_key_fingerprint` on its current `app` row after platform attestation or
one confirmation on the desktop's own computer. The field is the lowercase 64-hex
SHA-256 of the raw decoded approval public key (SEC1 or DER as specified below). To register,
the sent key must match that field. On every signed answer, including a retry, the
stored key must still match it for the same fingerprint and current pairing id.
Requesting a `secret.delete` statement, either for `{name}` or for another
computer's password, also requires that match.
A missing or nonmatching proof is permanent `approval_key_unproven`; the vault
writes nothing, including no pairing observation, request decision or audit row.

A phone needs the build mark whatever its row says. Its current `phone` row may also
say in `attested_by` which proof of the genuine app Callosum accepted, and that
decides whether the row's `approval_key_fingerprint` matters:

| `attested_by` on the `phone` row | Registering keys | Signed answers |
|---|---|---|
| `"app_attest"` (iPhone) | create-only; the row's key is ignored, because it names the iPhone's separate Connected Devices key | verified against the stored key |
| `"android_key"` | the row's key decides, as for `fed-app:` | the row must still prove the stored key, as for `fed-app:`, including on a retry and for the `secret.delete` statement request |
| `"none"`, or any other present value, including one that is not a string | permanent `phone_not_attested` for new or different keys, with nothing written; resending exactly the stored keys gives `already_stored` | verified against the stored key |
| member absent (an older Callosum) | as for `"app_attest"` | as for `"app_attest"` |

For `"android_key"`, a missing or nonmatching proof is the same permanent
`approval_key_unproven`, and nothing is written. Keys already stored stay stored when
a row changes to `"none"`. `attested_by` is read only on `phone` rows.

`secret.list`, `secret.home` and `secret.deposit_keys` remain available without the
mark because they read inventory, home location or public deposit keys rather
than grant authority. `secret.deposit` is unchanged: its authenticated Hybrid
Public Key Encryption (HPKE) deposit creates a secret but grants no access.
`key.deposit` uses the same phone admission as `secret.deposit`, with its own
envelope; it may bind grants that were already approved. `connect.describe`
also needs no build mark because it only reads catalog data and connected flags.
`secret.revoke_grant` is also
unchanged: it is unsigned and only removes access. Their existing pairing,
registration, home-role and feature gates still apply.
A paired device's `connectors.list` and `connectors.watch` queries are also unchanged:
they expose connector inventory, not signing authority or approvals.

1. Check exact request keys, grammar and sizes. Grammar faults use `invalid_params`
   Error frames with no class, fixed content-free messages. Other exceeded limits use
   `limit_exceeded` result errors.
2. Except for `deposit_keys`, perform an uncached `callosum.paired_devices_read` lookup
   for the route identity (`fed-phone:<fp>` or `fed-app:<fp>`). No answer/transient
   refusal gives `pairing_unavailable`; an absent device gives `phone_not_registered`.
   Persist answered pairing/absence observations where the operation uses them;
   where the row decides the approval key, refuse unproven registrations and answers
   before writing an observation, and refuse new keys the same way for a phone whose
   row reports no accepted proof of the genuine app.
   `ck auth secret phone-gate status` performs no pairing lookup.
3. Except for `deposit_keys` and registration, require keys under the current
   `(fingerprint, pairing_id)`, otherwise `phone_not_registered`.
4. Run operation checks and mutation in one serializing store write transaction. The
   1,500 ms `PHONE_OP_DEADLINE` applies until transaction admission. At or after the
   deadline, store only the answered observation and answer `pairing_unavailable`.
   Once admitted, the transaction can finish even if the caller stops waiting.

Storage and audit failures inside the transaction roll back its changes. But the daemon
also returns `store_error` if it cannot collect the result of the task that ran the
transaction. The caller cannot tell these cases apart. After `store_error`, a timeout
or a lost reply, do not claim that nothing changed. Check the current state before
offering another write. The `transient` class alone does not mean a retry is safe.

Approve and delete step 2 verify the signed canonical envelope and return ordered per-item results.
Grant revocation is unsigned, but still requires the phone preflight.

### Phone changes: `manage.*`

A paired device changes this vault's own sign-ins, keys and Fonsos' secrets with ten
operations. The device is a phone (`fed-phone:`) or the Alfonso Desktop of another computer
(`fed-app:`); [what differs for a desktop](#from-the-desktop-app-on-another-computer) is
below. Each body is the Desktop counterpart's body without `v`, plus the row's
`incarnation` from the `connectors.list` reply (`secret.list` for a secret) the person
acted on. The change runs the counterpart's
own code (its safety level, grant protection and audit chain); the audit actor is
`operator_device:fed-phone:<fingerprint>` or `operator_device:fed-app:<fingerprint>`. Each
returns its counterpart's success reply unchanged.

| op | body (required unless marked) | counterpart | asks on a phone |
|---|---|---|---|
| `manage.logout` | `id`, `incarnation` | `admin.logout` | always |
| `manage.remove` | `id`, `incarnation`, `items`¹ | `admin.remove` | always |
| `manage.reactivate` | `id`, `incarnation` | `admin.reactivate` | always |
| `manage.set_plan` | `credential_id`, `plan_tier`, `since_ms` (optional), `incarnation`, `items`¹ | `admin.set_plan` | never |
| `manage.set_charge_basis` | `credential_id`, `incarnation`, `charge_basis`, `allowance` (optional), `items`¹ | `admin.set_charge_basis` (v3) | never. Vaults before v0.7.0 asked at Careful and Locked when the key could cost more afterwards |
| `manage.clear_condition` | `credential_id`, `incarnation` | `admin.clear_condition` | always |
| `manage.revoke_grant` | `grant_id`: a `cg_` id from a row's `permissions` | Approvals' `permissions.revoke` for a non-`fleet:` id; success is `{"outcome":"revoked"}` | always |
| `manage.sync_resolve` | `id`, `keep`, `candidates` | `admin.sync_resolve` | always |
| `manage.set_this_computer_only` | `credential_id`, `incarnation`, `this_computer_only` (boolean), `items`² | `admin.set_this_computer_only` (v2) | always |
| `manage.secret_set_this_computer_only` | `name`, `incarnation`, `this_computer_only` (boolean), `items`² | `admin.secret_set_this_computer_only` (v1) | always |

`candidates` holds the reviewed `{item_id, version}` pairs, 2 to 256 with unique ids. On
this route the order of `candidates` and `items` doesn't matter; vaults up to `b81d0ee5`
refuse any order but ascending by `item_id` with `invalid_params`.

¹ `items` is the reviewed `{item_id, version}` set. It is required when the row is a
synced name and refused `invalid_params` when it isn't. `items` on `logout`,
`reactivate` or `clear_condition` is `invalid_params`. The device sends `items`
exactly when the `connectors.list` row it acts on carries a `sync` member, copying
`sync.items` as `{item_id, version}`; a this-computer-only row has no `sync`.

² The same set, from the row's `sync.items` on `connectors.list` or `secret.list`. It is
required when `this_computer_only` is `true` and the row is a synced name, and refused
`invalid_params` when the row isn't one or when `this_computer_only` is `false`.

The two this-computer-only operations keep a saved key or a Fonso's secret on the
computer the device sends the request to (`true`), or share it with all the person's
computers again (`false`). A vault that serves both lists the capability
`manage-this-computer-only/v1` under `capabilities.provides`. The person is asked in both
directions at every safety level: keeping can delete the copies on other computers, and
sharing hands the value to all of them. A row that already has the requested value
answers success without asking anybody and without an audit row, and its `items` aren't
compared, so a request can be sent again after a lost reply; the row and its
`incarnation` must still match. Recorded samples:
[`manage-this-computer-only-v1`](../crates/credentials-module/tests/fixtures/manage-this-computer-only-v1/README.md).

After a lost `manage.sync_resolve` reply, read `connectors.list` again (recorded
before/after rows are in
[`manage-resolve-after-v1`](../crates/credentials-module/tests/fixtures/manage-resolve-after-v1/README.md)).
The choice is made once the row has no same-name choice open any more (no
`sync_conflict` member): a `sync.items` `item_id` that isn't among the request's
`candidates` item ids, or is `keep`, means it's made (keeping this computer's own
item keeps its `item_id` and raises `version` by one; keeping another computer's
item mints a new `item_id` at version 1), while one of the `candidates` item ids
that weren't chosen (one other than `keep`) means somebody decided differently.
Sending the same request again is harmless: once the choice is closed it answers
`not_found` without asking the person to confirm and without changing the row, and
if the reviewed candidates are still open it applies that choice.

`manage.set_charge_basis` takes the counterpart's `charge_basis` values:
`subscription_included`, `metered_api` (optionally with an `allowance`), or `null`,
which drops the person's choice and its allowance so the catalog's value applies
again. None of them asks a phone, at any safety level. `ck auth set-charge-basis` and the
desktop app on this computer keep their question at Careful and Locked, and a desktop app on
another computer is asked every time.

On a paired device's route (`fed-phone:` or `fed-app:`), every
`connectors.list` row also carries `permission_labels`: one `{id, label}` for each
id in `permissions`, in the same order. `permissions` is unchanged. `label` names
the holder as a `manage.revoke_grant` confirmation does: an enrolled consumer's
display name, else the module's `display_name` from the daemon's `catalog.list`,
else the principal id, cleaned like a summary's names. The listing reads
`catalog.list` within `PHONE_OP_DEADLINE`, only when a row lists a module's
permission; a refusal or no answer labels that permission with its principal id
and never fails the listing. Other routes' rows, and `connectors.watch` snapshots
on every route, don't carry `permission_labels`.

The operations are served only on a `fed-phone:` or `fed-app:` route with both gates On,
ahead of the paired-device preflight above, with no secrets-home or approval-key
registration gate. Every other caller, including Desktop's own route and
member channels (`fed-computer:`), gets uniform `not_found`. There is no forward to another
vault: a change to a synced key spreads by sync, and a sign-in copy is changed on its home.

Checks run in this order and the first failure answers:

1. the method is a `manage.*` name;
2. the caller is a paired phone or desktop app (`not_found` otherwise);
3. an uncached `callosum.paired_devices_read` lookup within `PHONE_OP_DEADLINE`
   (`pairing_unavailable` for no answer, a transient refusal or the deadline;
   `phone_not_registered` for an absent device);
4. on a phone's route, `peer_build` is exactly `"production"` (`phone_not_attested`). It
   isn't checked on a `fed-app:` route;
5. this computer's sync can exchange items (`sync_not_ready`): the member gate is on, login
   sharing is not off and `secrets_sync` is on. `sync_resolve` always needs it. The two
   this-computer-only operations need it to share a row, which promises a copy on every
   computer. With `this_computer_only: true` they only take the row out of sync, so they
   work while sync is off, and the delete notes for the other computers wait until it is on
   again. The other operations are checked at step 7 or not at all;
6. the body has exactly the keys above, no `v`, `op` or bearer (`invalid_params`);
7. the row is held here as a row or a copy, the grant is a visible `cg_` grant, or the
   name has a live same-name choice (`not_found`); for `remove`, `set_plan` and
   `set_charge_basis` on a synced name, sync as in step 5 (`sync_not_ready`), because these
   changes travel with the key; `items` presence (`invalid_params`). `logout`, `reactivate`,
   `clear_condition` and `revoke_grant` concern only this computer and never need sync;
8. a sign-in copy (`manage_home_elsewhere`, for the operations that name a
   `connectors.list` row by `id` or `credential_id`; not `sync_resolve`);
9. the row's `incarnation` (`row_changed`) and the reviewed set (the Desktop
   counterpart's codes), then the counterpart's own pre-checks. The this-computer-only
   operations check `this_computer_only_not_applicable` before the set, and answer
   success here when the row already has the requested value. So do `set_plan` and
   `set_charge_basis` from a desktop;
10. the safety level's planned access changes (no level refuses these operations);
11. the person's confirmation on the device that asked, for an operation that asks there;
12. the change, in one transaction that checks the incarnation, copy and reviewed set
    again and can answer `not_found`, `manage_home_elsewhere`, `row_changed` or a
    reviewed-set code with nothing changed.

Every refusal is a `Response` whose result is `{"error":{"code","class",...}}`:

| code | class | when / extra members |
|---|---|---|
| `not_found` | `permanent` | neither a phone nor a paired desktop app, unknown row or grant, a non-`cg_` grant id, a row held only on another computer, a grant revoked while the prompt was open |
| `pairing_unavailable` | `transient` | pairing lookup unavailable or past the deadline |
| `phone_not_registered` | `permanent` | the device, phone or desktop, is absent from the pairing roster |
| `phone_not_attested` | `permanent` | phones only: not a production build |
| `sync_not_ready` | `permanent` | somebody turned the sync off on this computer, and the change would have to reach the others. `error.reason` is `secrets_sync_off`, `login_sharing_off` or `member_mapping_off`, and `error.message` is a text for the person, such as "Sync of saved keys is off on this computer." Treat an unknown reason like none |
| `sync_not_ready` | `transient` | the vault hasn't started to sync yet; no `reason`. Vaults before v0.7.0 sent this for a setting that is off, too, and refused every operation then |
| `invalid_params` | `permanent` | malformed body, missing field, bearer, `items` where refused |
| `manage_home_elsewhere` | `permanent` | the row is a copy; `error.detail` is `{"home_computer":"fed-computer:<32 hex>"}` |
| `row_changed` | `permanent` | the row's `incarnation` differs from the request |
| reviewed-set codes | as Desktop | a stale or conflicting set: `not_found`, `statement_outdated`, `sync_conflict_unresolved`; `sync_update_needed` |
| `this_computer_only_not_applicable` | `permanent` | a this-computer-only operation on a row that sync never shares: a sign-in made in the browser, a signing key, or a local-program secret that belongs to another computer |
| `approval_declined` | `permanent` | the person declined; `error.reason`, optional `error.retry_after_ms` |
| `approval_unavailable` | `transient` | timed out, a non-`confirmed` outcome or no `operator.confirm`; `error.reason`. A desktop also gets [`error.message`](#from-the-desktop-app-on-another-computer) for two reasons |
| `store_error` | `transient` | the confirmation path's store failure |

The confirmation is one `operator.confirm` request with the channel and epoch of the
device's route, `kind: "operation"` and `operation` set to the `manage.*` name; it also covers
the counterpart's planned access changes. The change applies only on `"confirmed"`
and only while that route is still live; a route rebound during the prompt gets
no change and no reply. No `manage.*` name is in the manifest's `confirm_operations`.

The summary says the change in plain words and never carries a value or a raw id
(`fed-computer:`, `cg_`, a credential id when the row has a name, or a wire value
such as `subscription_included`). A row is named as `connectors.list` names it,
`name (label)`; a company gateway row's name is its `gateway.name`. Computers are
named from Connected Devices' `callosum.computers_read` (params `{}`), read within
`PHONE_OP_DEADLINE` only when a summary is built; a refusal, no answer or a computer
without a `name` leaves it unnamed. A change says "on all your computers" when sync
carries it (a synced key's removal, plan or cost setting) or when other computers'
copies of the login follow this row (signing out, turning on again, clearing a
problem or removing a login); otherwise it names this computer. A removed
permission is named by its holder's label: an enrolled consumer's display name, else
the module's `display_name` from the daemon's `catalog.list` (read only for a
module holder), else `<principal id> access to <subject>`. A same-name choice names
the kept copy's computer and UTC date, with no time of day, and lists no versions.
Keeping a row on this computer says "delete it from your other computers" only when they
delete it: when the live values differ, the other computers keep theirs and the summary
says so. A secret is named by its name.
For example:

| op | summary |
|---|---|
| `logout` | `Sign out of OpenAI (work) on Work MacBook.` |
| `reactivate` | `Turn on Claude (personal) again on all your computers.` |
| `clear_condition` | `Clear the problem reported for OpenAI (work) on the computer it was sent to.` |
| `remove` | `Delete OpenAI (work) on Work MacBook. This can't be undone.` / `Delete OpenAI (work) from all your computers. This can't be undone.` |
| `revoke_grant` | `Remove a permission on Work MacBook: Claude sign-in for Pi.` / `Remove a permission on Work MacBook: plexus access to OpenAI (work).` |
| `sync_resolve` | `Keep the copy of OpenAI (work) saved on Home iMac on 18 Dec 2026 and replace the copy saved on another computer.` / `… and replace 2 other copies.` |
| `set_this_computer_only`, `secret_set_this_computer_only` with `true` | `Keep OpenAI (work) on Work MacBook only, and delete it from your other computers.` / `Keep OpenAI (work) on Work MacBook only. Your other computers keep their own keys of that name.` / nothing synced yet: `Keep OpenAI (work) on Work MacBook only.` |
| the same with `false` | `Share OpenAI (work) with all your computers.` |

The daemon shows a summary only if it is 1 to 200 characters (Unicode scalar
values, `MAX_MANAGE_SUMMARY_CHARS`), has no whitespace at either end, and every
character passes `subc_protocol::manifest::is_display_safe_char`; otherwise it
refuses `operator_summary_invalid` and no prompt appears. So every summary is one
line within that rule. In a row name, label, computer name or holder name, each
character that fails `is_display_safe_char` becomes a space, runs of whitespace
become one space, and the ends are trimmed. A sentence still longer than 200
characters cuts the row name to 48 characters and each computer name to 32, then
the holder name to 32, then the row name further until it fits; a cut name ends in
"…" and the words around the names are never cut.

#### From the desktop app on another computer

A login lives on one computer, and the person's other computers hold a copy. So that nobody
has to choose a computer, the Alfonso Desktop of another computer sends the ten operations to
the vault that holds the row, over its own pairing with that computer, on a
`fed-app:<32 lowercase hex>` route. A vault that serves it lists the capability
`manage-desktop/v1` under `capabilities.provides`; an older vault answers `not_found`.
Bodies, order of checks, replies and refusals are the phone's, except for this:

* **No build mark.** Desktop apps have no `peer_build` on a `fed-app:` route. Connected
  Devices checks each signed confirmation against the app's registered approval key.
* **Every operation asks**, also `set_plan` and `set_charge_basis`, at every safety level,
  because no mark vouches for the app and only the person's confirmed answer does. The
  service shows "Verify it's you" on the desktop that opened the route, and only there.
  Without a `confirmed` outcome nothing changes. A row that already has the wanted plan,
  charge setting or this-computer-only mark answers success, without a question and without
  an audit row.
* **A text for the person.** `approval_unavailable` has `error.message` for the two
  `error.reason` values of ordinary use. For every other reason `message` is absent. Treat an
  unknown reason like none.

  | `reason` | when | `message` |
  |---|---|---|
  | `no_key` | the vault's computer has no approval key for that app yet | `The other computer doesn't have this app's approval key yet.` |
  | `not_connected` | Alfonso isn't connected on the requesting desktop | `Alfonso is disconnected on this computer. Try again when it reconnects.` |

A desktop reads the rows as the phone does: `connectors.list` with `permission_labels`, and
[`secret.list`](#secretlist) with `sync` for the `items` of
`manage.secret_set_this_computer_only`. A vault without `manage-desktop/v1` leaves both out on
a `fed-app:` route. `push.secrets_read`, `key.deposit` and `secret.deposit` stay with the
phone. Recorded samples:
[`manage-desktop-v1`](../crates/credentials-module/tests/fixtures/manage-desktop-v1/README.md).

### Phone operations: closed key sets and golden examples

All base64url is strict and unpadded and rejects nonzero trailing bits. Names are 1–64
ASCII bytes `[A-Za-z0-9][A-Za-z0-9._-]*`; refused grammar is `invalid_params`, 65 bytes is
`limit_exceeded`. Deposit, request and grant ids are canonical 26-character Crockford
ULIDs. Hex is lowercase.

#### `secret.phone_keys_register`

Both classes send `{deposit_pub, approval_pub}`. `deposit_pub` is 64 hex characters
for the X25519 deposit key. `approval_pub` accepts:

- On `fed-phone:` and `fed-app:`: 130 hex characters for an on-curve,
  uncompressed SEC1 P-256 key.
- Only on `fed-app:`: 588 hex characters for a canonical 294-byte X.509
  SubjectPublicKeyInfo DER with `rsaEncryption` and explicit NULL parameters,
  a modulus of exactly 2048 bits (top bit set), and exponent 65537. The submitted
  bytes must equal the canonical re-encoding of the key. An RSA key on an
  admitted `fed-phone:` route or any other key encoding is `invalid_params`.

A desktop must check that the vault provides `approval-key-rsa/v1` before
registering an RSA key. The vault stores `approval_pub` as submitted after hex
decoding. Schema migration 65 widens the length check on `secret_phone_keys`
without changing existing keys, pairing ids or timestamps. Take a store snapshot
before deploying the migration; rolling back to a binary with an older schema
requires restoring that snapshot.

Reply `{status}`, with `stored`, `already_stored` or `replaced`.

<!-- golden:phone_keys_register.request -->
```json
{"deposit_pub":"5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22","approval_pub":"046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"}
```

<!-- golden:phone_keys_register.result -->
```json
{"status":"stored"}
```

The first registration for a pairing answers `{"status":"stored"}`. After admission,
an identical retry answers `{"status":"already_stored"}`. On `fed-app:`, and on
`fed-phone:` when the pairing row says `attested_by: "android_key"`, the row decides
the approval key: if either submitted key differs, the vault replaces both keys when
the current pairing row proves the submitted approval key but no longer proves the
stored approval key.
The vault updates both keys and appends a `secret_phone_replace` chain row in the same
transaction, then answers `{"status":"replaced"}`. Existing grants are unchanged;
unanswered requests verify against the key registered when the answer arrives.

Where the row decides, a missing or nonmatching proof for the submitted approval key
gives `approval_key_unproven` before registration is attempted. A phone whose row has
any other `attested_by` value than `"app_attest"` or `"android_key"` gets
`phone_not_attested` for new or different keys, and nothing is written. Different keys
give `phone_key_conflict` on every other phone (registration there stays create-only),
or when the row decides and still proves the stored approval key. A conflict adds no chain row, but records one
best-effort `secret_use_refusal` diagnostic under `secret-phone|<fp>` with principal
kind `phone`, id `fed-phone:<fp>` or `fed-app:<fp>`, detail `phone_key_conflict`.

**Paired approval signatures.** The stored key determines verification; the
answer neither selects an algorithm nor changes the signed bytes. A 65-byte
SEC1 key verifies ECDSA P-256 with SHA-256 and an X9.62 DER signature. A
294-byte RSA SPKI verifies a signature of exactly 256 bytes with
RSASSA-PKCS1-v1_5 and SHA-256. Both sign the exact decoded canonical envelope
bytes. A signature for the other key form or an incorrect RSA signature length
fails signature verification. Synthetic RSA registrations and answers are
recorded in `crates/credentials-module/tests/vectors/vault-app-approval-vectors-v2/`.

#### `secret.deposit_keys`

Request `{}`. Reply `{member_id, keys: [{state, key_id, pub}]}`. `member_id` is this
vault's `federation.self_member`; `key_id` is the first 8 bytes of SHA-256 over the raw
public key; `pub` is the 32-byte X25519 public key. `state` is `current`; no `next` key is
returned in this version. Missing member id, or an inactive, non-KEM or undecodable deposit
key, gives `secret_setup_incomplete` without replacing the key. No pairing lookup is made.

<!-- golden:deposit_keys.request -->
```json
{}
```

<!-- golden:deposit_keys.result -->
```json
{"member_id":"fed-computer:22222222222222222222222222222222","keys":[{"state":"current","key_id":"0123456789abcdef","pub":"57db4b359f23ae5e146e4e2512056704722506348c150c14753d0c933d04d421"}]}
```

#### `secret.deposit`

API key: `{deposit_id, member_id, name, kind: "agent_api_key", host, path_prefix?,
location, enc_b64url, ciphertext_b64url}`. `location` is mandatory:
`authorization_bearer`, `authorization_basic:<user>`, `header:<name>`, `query:<name>`
or `json_pointer:<pointer>`. Basic sign-in creation requires `secret.basic_auth`
to be on; its grammar and creation gate are specified below.
`path_prefix` is omitted for "every path". This flat form takes no `port`: a deposit whose
rule names one uses `rules`, also for a single rule, and a `port` beside `host` is
`invalid_params`. See [Ports and IP addresses](#ports-and-ip-addresses-in-api-key-rules).

<!-- golden:deposit.request.api_key -->
```json
{"deposit_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","member_id":"fed-computer:22222222222222222222222222222222","name":"key","kind":"agent_api_key","host":"x.test","path_prefix":"/repos/a","location":"header:X-Api-Key","enc_b64url":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ciphertext_b64url":"AA"}
```

Login: `{deposit_id, member_id, name, kind: "site_login", origin, enc_b64url,
ciphertext_b64url}`, with no host, path-prefix or location keys.

<!-- golden:deposit.request.site_login -->
```json
{"deposit_id":"01ARZ3NDEKTSV4RRFFQ69G5FAW","member_id":"fed-computer:22222222222222222222222222222222","name":"login","kind":"site_login","origin":"https://x.test","enc_b64url":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ciphertext_b64url":"AA"}
```

Reply `{status, incarnation?}`: `stored` with the new record's incarnation (32 hex), or
`already_stored` with no incarnation.

<!-- golden:deposit.result.stored -->
```json
{"status":"stored","incarnation":"0123456789abcdef0123456789abcdef"}
```

<!-- golden:deposit.result.already_stored -->
```json
{"status":"already_stored"}
```

Ciphertext is at most 16,384 bytes. HPKE Auth uses the registered phone deposit key and
info `cortexkit/claustrum/secret-deposit/v1`; `enc` is 32 bytes.

Deposit transaction order: validate local key/self member; consult permanent deposit-id
tombstone; check the multi-host and Basic sign-in settings; require current member and
open rebuilt AAD; validate plaintext and service-key usability; refuse any existing name,
corrupt included; store encrypted record and tombstone atomically. A
matching digest/current member/live incarnation answers `already_stored`, otherwise a
used deposit id gives `deposit_conflict`. A usable deposit with a new id for an existing
name gives `name_exists`.

For both `secret.deposit` and `key.deposit`, the same vault database remembers a committed
deposit ID across reconnects and restarts, without a time limit. A repeat must pass the
current admission checks and use the original request, including the same sealed bytes.
A matching receipt confirms the earlier save, not that the value is still unchanged.
If the original item was deleted, the receipt prevents the repeat from recreating it.
If the first save never committed, or the database was restored from before that save,
the request can still create an item. A repeat is not a read-only status check.

Invalid plaintext writes no tombstone, so a corrected ciphertext may reuse the id. A
`member_id` that is not the current one, or associated data that does not open, answers
`not_found`.

A new `agent_api_key` that the shared service-key rule refuses returns a permanent
`secret_key_unusable` result error. Its `reason` is `too_short` (with `min_length: 16`,
in bytes), `placeholder_text`, or `unsendable_character` (a byte a bearer or other
header cannot carry). Only `too_short` includes `min_length`. The reply never includes
the key or its actual length. An empty key still returns the `invalid_params`
transport error. Nothing is stored or audited as stored for a refused key, the name
is not taken, and the same deposit id can be used again with a corrected key. The
service-key rule does not apply to passwords or to existing or synced records.

#### `key.deposit`

Phone route only. Send the closed object
`{deposit_id, member_id, provider, label?, connect_ref?, enc_b64url, ciphertext_b64url}`.
`deposit_id` is the same canonical Crockford ULID as `secret.deposit`, and
`member_id` is the destination `fed-computer:<fingerprint>`. `provider` is a
catalog key (1–64 bytes of `a-z0-9._-`), `label` is 1–64 bytes of `A-Za-z0-9._-`,
and `connect_ref` is 1–128 bytes of `A-Za-z0-9._:-`. Omit either `label` or
`connect_ref` when not used; neither may be `null`. `enc` decodes to 32 bytes and ciphertext to at
most 16,384 bytes of strict unpadded base64url.

HPKE Auth uses the registered phone deposit key and the vault public key from
`secret.deposit_keys`, with info `ck-key-deposit/v1`. Associated data is
compact UTF-8 JSON with the present keys in bytewise order: `connect_ref`,
`deposit_id`, `label`, `member_id`, `provider`. Omit absent members; no whitespace
or escapes are needed. Neither deposit operation can open the other's envelope.
The plaintext is a JSON object mapping field names to strings. For a multi-field
provider, the names and validation are those of `key.create`. A single-field
provider takes only `{"key":"…"}`. The phone can seal the key as pasted; the vault
trims surrounding whitespace before storing it, just as `key.create` does. The
vault refuses a blank key (including one that becomes empty when trimmed) and
runs local checks only, not a network probe.

| Step | Check | Refusal or outcome |
|---|---|---|
| 1 | Closed request grammar, decoded sizes, catalog lookup | `invalid_params` (transport Error, no class); `limit_exceeded` (`context_overflow`); `unknown_provider`, `wrong_provider_mode` (sign-in only), or `account_id_required` (key row needs a separate account id), all permanent |
| 2 | Shared phone admission: uncached pairing lookup, observation, current pairing, secrets-home role, registered keys | `pairing_unavailable` (transient), `phone_not_registered` or the role refusal (permanent) |
| 3 | Consult the shared deposit tombstone before checking or opening the destination envelope | Identical digest and current member, with the credential's original incarnation still present: original `{id, incarnation}`. Any other use of the same id, including across operations: `deposit_conflict` (permanent) |
| 4 | Require the current member and open the envelope for that member | `not_found` for a wrong member or unopenable envelope; `secret_setup_incomplete` if the vault's member id or deposit key is unusable (permanent) |
| 5 | Verify the plaintext, exact field names and values | `invalid_fields` or `invalid_field` (permanent; `field` names only the catalog field) |
| 6 | Check the connection reference, then create at the catalog default id, with `:<label>` if present | `connect_ref_bound` (permanent) if the flow-usable key's reference has a live binding; otherwise `exists` (permanent) if any record occupies the id, or `{id, incarnation}` |
| any | Store or audit failure | `store_error` (transient) |

The digest covers `deposit_id`, `enc`, ciphertext and AAD, with the same framing
as `secret.deposit`. Tombstones store the target credential id, or `agent_secret`
for Fonso secret deposits. An identical resend advances the phone observation but
does not write another credential, tombstone, binding or audit row. Creation writes
the record, provider ids, categories, tombstone and any binding for `connect_ref`
in one fenced transaction. A `connect_ref_bound` refusal writes none of these, so
the refused deposit id is not consumed. A successful creation audits `Put` with actor
`fed-phone:<fingerprint>` and one `FlowGrantBind` per grant bound. A single-field key creates `api_key`, a
multi-field token key creates `token_key`, and neither makes a token on deposit.
With media keys set to `ask`, a deposited key isn't added to the voice-and-media
group. The result doesn't say so: `media_choice` of [`connect.describe`](#connectdescribe)
tells the app before it seals the key. Tell the person that voice and media can't use the key
yet. To add it, use [`admin.set_category`](#20-operatorop--desktop-vault-operations) on the desktop or
`ck auth set-category <id> --add media-provider`.

The [key-deposit-v1 vectors](../crates/credentials-module/tests/vectors/key-deposit-v1/README.md)
pin the HPKE inputs, encrypted requests and handler replies for single-field and
multi-field providers.

#### `connect.describe`

Send the closed object `{providers, resources?}` on a registered `fed-phone:` or `fed-app:` route or the
trusted desktop route (the same `operator_app` admission as `apikey.create`).
Paired routes check pairing, home role and registration; the trusted desktop
checks its own vault without requiring paired-device keys or
a local secrets home. Other routes cannot use this operation. There is no
`connectors.connected` operation.

`providers` is a list of 1–32 distinct provider ids, each 1–64 bytes of
`a-z0-9._-`. Bad lists, ids or request keys yield the transport `invalid_params`
Error (no class). `resources`, if supplied, is a list of at most 32 exact server URL
strings. Each must pass the MCP address rules in § 21, or the request yields
`invalid_params`. The successful Result without `resources` has the form:

```json
{"providers":{"openai":{"connected":false,"display_name":"OpenAI (API Key)","key_url":"https://platform.openai.com/api-keys","mode":"key"},"missing":{"unknown":true}}}
```

The display name and mode (`browser`, `device` or `key`) come from
`login.providers`. If both a sign-in and key row share an id, the key row wins.
`fields` appears only for multi-field rows and uses the same objects as
`login.providers`. An id with no listed row gets only `{"unknown":true}`.
`client` is copied from the chosen row: `"own"` means a first sign-in to a new id
needs the person's own OAuth app client ID and secret, and re-consent (signing in
again on an existing id) omits them and reuses the saved client. The member is
absent for every other provider; ignore values you do not know.
`key_url` is copied from a chosen `key` row: the provider's `https` page where a person
makes the key. It is absent where that row has none.
`note` is copied beside `key_url` from a chosen `key` row that carries one (today only
`apikey:google`). It is absent for every other provider. Show it above the key field, as it is.
Recorded replies with `note`: [connect-flow-v1.7](../crates/credentials-module/tests/fixtures/connect-flow-v1.7/).
`media_choice` (new in v0.7.0) is copied as well. It is `true` for a `key` row whose key the
vault would keep out of the voice-and-media group, because `media_keys_for_new_keys` is
`"ask"`, and absent otherwise. On the desktop, offer the choice and send it as `media`. A
phone's `key.deposit` can't carry it, so say there that voice and media can't use the key yet.
`connected` counts active, local `api_key`, `token_key` or `oauth` records with
that catalog key; remote copies, gateways, uncatalogued records and inactive
records do not count. A non-token record at a reserved `tokenkey:` id does not
count. The result includes no entry ids, labels, accounts, values or logo field.

The `mcp` provider row never has a `connected` member. If `resources` was sent,
the result also includes `resources`, an object keyed by the exact requested URLs.
Each value is `{"connected":true}` only if an active local MCP OAuth login, generic
or built-in, has that exact resource. Another path on the same host does not count.

#### `secret.approve`

Request `{envelope_b64url, signature_b64url, digests?, card_ref?}`. The envelope and
signature are described under "Signed statement and envelope" below, and `digests` under
[One signature for a whole card](#one-signature-for-a-whole-card). `card_ref` is the Cingulate
elicitation id of the card the phone answered, 1–64 ASCII graphic bytes; it is not signed,
takes part in no check, and is stored on each grant only for `permissions.list`. A
malformed `card_ref`, 65 bytes included, is `invalid_params`.

<!-- golden:approve.request -->
```json
{"envelope_b64url":"eyJkZWNpc2lvbiI6ImFsbG93IiwiZGV2aWNlX2ZpbmdlcnByaW50IjoiMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJkdXJhdGlvbiI6ImhvdXIiLCJncmFudF9leHBpcmVzX2F0X21zIjoxNzAwMDAzNjAwMDAwLCJpc3N1ZWRfYXRfbXMiOjE3MDAwMDAwMDAwMDAsIml0ZW1zIjpbeyJyZXF1ZXN0X2lkIjoiMDFIRjdZQVQwMDAwMDAwMDAwMDAwMDAwMDEiLCJzdGF0ZW1lbnRfc2hhMjU2IjoiZGUzMTc0ZmViMTRjZjJlMjllYzczMDgwZGY3ODVlZTYxNTc0OWQ2MzhjYzgxYmVkOWFhZTQ4MDc5ZDBjYjgxYiJ9XSwidiI6ImNrLXNlY3JldC11c2UtZW52ZWxvcGUvdjEifQ","signature_b64url":"MEUCIQDKRJk3gvG7EYBPT0xIKvcZn5bmJpnOEmY3t5fkhlkPtAIgBxhQIWr_XOuoTrazb1NrM-ZJ4FLMQhENmjQPQyuSlZw","card_ref":"card-1"}
```

Reply `{results: [{request_id, outcome: "granted"} | {request_id, outcome: "refused",
code}]}`, one entry per envelope item in envelope order. A local-program item is refused
with `secret_local_programs_disabled` when `secret.local_programs` is off or unreadable.
Ordinary secret items otherwise use `approval_invalid` and do not identify the failed
check. A paired desktop or phone can sign one `version` envelope containing `cred`,
`connect`, and ordinary flow secret requests together. The vault checks and applies
each item in envelope order in one transaction. In a multi-item envelope an entry
refusal is reported on that item, with the entry error code (for example,
`grant_conflict`, `credential_replaced`, or `approval_invalid`). It does not prevent
other valid items from granting. A single entry still returns `approval_invalid`
as an item refusal and other entry errors as a whole-reply `error`.

<!-- golden:approve.result -->
```json
{"results":[{"request_id":"01HF7YAT000000000000000001","outcome":"granted"},{"request_id":"00000000000000000000000000","outcome":"refused","code":"approval_invalid"}]}
```

A whole-envelope failure (strict parse, non-canonical bytes, an item carrying any key but
`request_id` and `statement_sha256`, duplicate request id, more than `MAX_ENVELOPE_ITEMS`
items, wrong fingerprint, or a signature that does not verify in the format of the
key registered under the current pairing) answers one `approval_invalid` result error
instead of `results`.

**The same bytes get the same answer.** A device whose reply was lost sends the exact
envelope bytes again and gets the first `results` back. Nothing is granted a second time,
even if the first grant was used or revoked since, and a revoked grant stays revoked. The
vault keeps the reply under the SHA-256 of the envelope bytes, for the route that sent it, and
it survives a restart. This holds on every route that takes `secret.approve`, and for each
form: a signature over the envelope, a list with `digests`, and the desktop answer that the
vault confirmed itself. How long:

| The first reply | How long the same bytes get it again |
|---|---|
| at least one item is `granted` | until 24 hours after the latest `request_expires_at_ms` of the requests that the envelope names |
| nothing is `granted` | until `issued_at_ms + 120000`, and only if the signature verified |
| any, but the device's key was removed since (fleet mode) | until `issued_at_ms + 120000`; after that the ordinary refusal |

What is checked before the kept reply is returned:

- In fleet mode, and on the trusted desktop route of this computer: the route's admission
  and the form of the call, but not the signature. Nobody is asked again.
- Before the switch to fleet permissions, on a paired route: also the pairing, the registered
  key and the signature. A withdrawn pairing gets `phone_not_registered`, and a signature made
  with a replaced key gets the whole-envelope `approval_invalid`.

The vault looks for a kept reply before it checks the issue time. The 120,000 ms limit on
`issued_at_ms` applies only to an envelope with no kept reply, so a new envelope outside that
window is still refused `approval_invalid`.

What `approval_invalid` means on a resend of the same bytes, with the pairing and key
unchanged: until the end of the first row above, a reply whose `results` are all
`approval_invalid` means that the vault never accepted this envelope, so none of its items was
granted. After that end the reply is no longer kept, and `approval_invalid` doesn't say whether
the envelope was accepted earlier. In a reply that also has `granted` items, `approval_invalid`
applies only to the item that carries it. An envelope that granted nothing loses its reply at
the end of the second row; a later resend can therefore get `approval_invalid` instead of its
first refusal code.

This is not a licence to re-sign: a different envelope naming an already-consumed request is
refused `approval_invalid`. The signed delete commit follows the same rules.

##### One signature for a whole card

One card can ask for several signed things: grant records (`fleet-grant/v1`) and one
approval envelope of this vault. The person checks once and the device signs once, over a list
of digests. Each reader looks for its own digest in the list. The signed text is the canonical
JSON (RFC 8785) of

```text
{"digests":["<sha256>",…],"kind":"signature-list/v1","signer":{"fingerprint":"<64 hex>","key":"device"}}
```

`digests` holds 2 to 64 digests of 64 lowercase hex characters, each greater than the one
before it. A digest is the SHA-256 of the exact bytes: of the record as decoded from
`record_b64url`, or of the envelope as decoded from `envelope_b64url`. One signed thing alone
keeps its own form, so a list of one is refused.

A vault that takes such a list advertises `signature-list/v1` in its manifest. It then takes
lists in two places: in the containers of grant records
([`fleet.record_deliver`](#fleet-record-guard-fleet-guardv1)) and here. A vault without the
capability refuses the member with `invalid_params`.

In `secret.approve`, `digests` is the list exactly as it was signed, and `signature_b64url` the
signature over the list's text. The device signs with its Connected Devices consent key, which
the envelope names in `device_fingerprint`; that is also the signer in the text. With
`digests`, the vault requires a list of the shape above that holds this envelope's digest, and
a signature over the list. Without `digests`, it requires a signature over the envelope alone,
as before. All other checks, their order and the replies are the same for both forms.

| What is wrong | Answer |
|---|---|
| `digests` is not an array of strings, `null` included | `invalid_params` |
| `digests` without `signature_b64url` | `invalid_params` |
| one digest, more than 32, not ascending, one twice, not 64 lowercase hex characters | whole-envelope `approval_invalid` |
| the envelope's digest is not in the list | whole-envelope `approval_invalid` |
| a signature over the envelope alone sent with `digests`, or a signature over a list sent without them | whole-envelope `approval_invalid` |
| the vault has not switched to fleet permissions | whole-envelope `approval_invalid` |

Only `secret.approve` takes `digests`. `secret.approve_batch`,
`access.approve` and the `secret.delete` commit refuse the member with
`invalid_params`. An answer that comes to the vault through the Approvals feed has no place for
the list either: it has one signed thing, and an envelope signed in a list there is a void
answer that closes the card.

The trusted desktop app on this computer can send a list too, see
[Desktop-confirmed answers](#desktop-confirmed-answers). Recorded calls and replies for all
three routes:
[`secret-approve-digests-v1`](../crates/credentials-module/tests/fixtures/secret-approve-digests-v1/).

**Which device keys may answer in fleet mode.** `device_fingerprint` names the device's
Connected Devices consent key, and the vault decides per request whether that key may answer.
The same rule covers a card, a flow entry statement, and an answer read from the Approvals feed:

| The key | Answer to `secret.approve` |
|---|---|
| counted when the request was filed, and is still in the same registration | accepted |
| is registered with this vault for the first time, after the request was filed | accepted, so a person can set up approvals because of a card and then answer that card |
| was removed, or registered again, after the request was filed | `pairing_revoked` |
| was removed earlier and counts again, but not yet when the request was filed | `pairing_revoked` |
| is not confirmed by a Connected Devices read since the vault was recovered from a backup | `pairing_revoked`, and the request stays open |
| is unknown to the vault | `approval_key_unknown`, and the request stays open |

Any of these refusals covers every item of the envelope. A removed or returning key ends the
requests it may not answer, but only with its own valid signature. An envelope that only names
its fingerprint gets the same `pairing_revoked` and leaves them open. For a key that may answer,
a signature that does not verify is the whole-envelope `approval_invalid`, which neither grants
nor ends anything.

A backup lacks the registrations and removals made after it was taken. So after
`ck auth recover`, a first-time key may answer only requests made after the recovery. For a
request made before it, or in the same millisecond, the vault refuses a key with no
registration on file for that request, as it does a returning key.

#### `secret.list`

The trusted desktop route may call `secret.list` without pairing or registered phone
keys. It gets the same inventory and home-role refusals as the paired, registered phone.
An unstamped direct route gets the desktop carrier refusal in § 20.

Request `{}`. Reply `{secrets: [{name, kind, incarnation, state, unusable_reason?, host?,
path_prefix?, port?, location?, origin?, this_computer_only?, sync?, sync_conflict?, waiting_computers?, grants: [{grant_id, scope: {owner, kind, ref}, coverage, duration,
agent_id, expires_at_ms?, last_use_ms?, local_use?}], flow_grants: [{grant_id, flow: {flow_id,
version, install_id}, duration, methods?, last_use_ms?}]}],
ssh_keys?: [{credential_id, incarnation, fingerprint, grants}], rule_ports?: true}`. An API key carries `host`,
`location` and `path_prefix` (omitted when it covers every path); a login carries `origin`.
`port` stands beside `host` only when the rule names one ([Ports and IP addresses](#ports-and-ip-addresses-in-api-key-rules)).
At the top of the reply, `rule_ports: true` says that this vault would take a `secret.deposit`
with a port or an IP address right now, by the deposit's own checks: Approvals and
Code Tools on this computer read such rules, a vault with fleet permissions can sign them in a permission
record, and the vault can take deposits. Otherwise the member is absent,
never `false`. Every route that serves the list carries it, because a paired phone can't read
the capabilities of modules.
`state` is `active` or `corrupt`. A secret [marked this computer only](#adminset_this_computer_only)
carries `this_computer_only: true`; the member is absent on every other secret, never
`false` or `null`, so an unmarked row is unchanged. `ssh_keys`, `programs_elsewhere` and the
fleet page's `other_computers` never carry it. On a paired device's route (`fed-phone:` or `fed-app:`) and
the trusted desktop's, a secret with live sync items carries `sync`, and `sync_conflict` while their
values differ, in the shape of [the duplicate listing](#listing-duplicates-and-resolving-a-candidate);
both are absent on a secret that isn't synced or is marked this computer only. A vault
without the capability `manage-desktop/v1` leaves them out on a `fed-app:` route, and also
`programs_elsewhere`. The device sends `sync.items` back as the
reviewed set of [`manage.secret_set_this_computer_only`](#phone-changes-manage).
`waiting_computers` is a sorted, nonempty array of member
ids (`fed-computer:<32 hex>`): computers that are paired and share their secrets with this
one at the moment, but don't have this secret yet, because their vault is too old to read
its port or IP address. It is absent when there are none. `unusable_reason` stands only
beside `state: "corrupt"`. Its values so far are `address_refused`, for a row that was stored
under earlier rules and whose address isn't allowed any more, and `other_computer`, for a
secret for a local program that came here with the vault of
[another computer](#secrets-for-local-programs) and works only there. Further values can come; a
reader shows a row with one that it doesn't know as damaged, like a `corrupt` row without
the member. Such a row keeps its name, kind and incarnation, and in the flat form its
`host`, `path_prefix` and `location`, and is deleted like any other. A Fonso grant always names its `agent_id`, `null` when
the statement named no Fonso, and omits `expires_at_ms` when its duration is `permanent`.
A flow grant appears in `flow_grants` with `flow` and duration `version` in place of an
asking scope and coverage, and carries `methods` only for an API key. A grant of either
kind omits `last_use_ms` until it has served a call. Material, its digests and requested
paths never appear.

`secrets` holds a secret for a local program only on the computer it belongs to. The ones of
the person's other computers are listed in

```text
programs_elsewhere?: [{computer: "fed-computer:<32 hex>", secrets: [{name, kind: "local_program",
  program, use, targets, sync, sync_conflict?}]}]
```

sorted by `computer`, then `name`. Each is a secret whose sealed copy this vault keeps. It can't
be used here, and its `sync` is always present, with what this vault holds. The member is the
same before and after [the switch to fleet permissions](#secretlist-after-the-switch-to-fleet-permissions).
Local program approvals stay on their own computer. Never attach a signed permission from
`other_computers` to a password by name, even on the same computer. It may refer to a key
that used to have that name. `programs_elsewhere` is absent when there are no such passwords.
It appears only on the routes that carry `sync`, and it
needs no complete catch-up. An entry can name a computer that isn't paired any more: a computer
that was removed for good keeps its secrets in the list until somebody deletes them. Such a
computer is named by its machine id. The same `name` often stands in `secrets` and under
several computers; these are different secrets. A supported app can
[delete the reviewed copies of a password saved on another computer](#deleting-a-password-saved-on-another-computer)
from the vault that listed it, even when the password's computer is offline. This works
with both the forwarded and fleet lists. The copies still can't be used here.

A local-program grant includes `local_use: {program, use, target}`. `ssh_keys` lists
keys with live SSH signing grants and is omitted when none exist. Each key's `grants`
use the same shape as the Fonso grants in `secrets`, including `local_use`.

<!-- golden:list.request -->
```json
{}
```

<!-- golden:list.result -->
```json
{"secrets":[{"name":"key","kind":"agent_api_key","incarnation":"0123456789abcdef0123456789abcdef","state":"active","host":"x.test","path_prefix":"/repos/a","location":"header:X-Api-Key","grants":[{"grant_id":"01HF7YB0000000000000000001","scope":{"owner":"reserved:prefrontal-core","kind":"head","ref":"H"},"coverage":"scope","duration":"permanent","agent_id":"agent-A","last_use_ms":1700000003000}],"flow_grants":[]},{"name":"login","kind":"site_login","incarnation":"fedcba9876543210fedcba9876543210","state":"active","origin":"https://x.test","grants":[{"grant_id":"01HF7YB0000000000000000002","scope":{"owner":"reserved:prefrontal-core","kind":"worker","ref":"W"},"coverage":"scope","duration":"hour","expires_at_ms":1700003600000,"agent_id":null,"last_use_ms":1700000002000}],"flow_grants":[]}]}
```

Expired grants are swept only after admission (current-pairing registration for the
phone, the trusted bind for the desktop), with one `secret_grant_expire` chain row per
removal.

An API key and a login with live flow grants, neither used yet:

<!-- golden:list.result.flow -->
```json
{"secrets":[{"name":"key","kind":"agent_api_key","incarnation":"0123456789abcdef0123456789abcdef","state":"active","host":"x.test","path_prefix":"/repos/a","location":"header:X-Api-Key","grants":[],"flow_grants":[{"grant_id":"01HF7YB0000000000000000001","flow":{"flow_id":"daily-fetch","version":7,"install_id":"install-A"},"duration":"version","methods":["GET"]}]},{"name":"login","kind":"site_login","incarnation":"fedcba9876543210fedcba9876543210","state":"active","origin":"https://x.test","grants":[],"flow_grants":[{"grant_id":"01HF7YB0000000000000000002","flow":{"flow_id":"daily-fetch","version":7,"install_id":"install-A"},"duration":"version"}]}]}
```

`crates/credentials-core/tests/vectors/secret-list-flow-v1.json` pins four phone samples:
an unused API-key flow grant, a used API-key flow grant with `last_use_ms`, an API key
with both Fonso and flow grants, and a login flow grant without `methods`. Each case
includes the `secret.list` request, the decoded reply inside the phone route's `result`
envelope, and the exact reply bytes as unpadded base64url with their SHA-256. The vault
emits these samples from real deposits, signed approvals and listing; regenerate them
with `CK_EMIT_SECRET_VECTORS=1` and the
`secret_list_flow_ckios_vectors_are_emitted_by_vault_code_and_pinned` test.

##### `secret.list` from the operator command

`ck auth secret list` and `ck auth secret grants` send `{"op":"secret.list","v":1}`
inside `admin.op`. Both operator gates apply, including the MAC over the exact body.
No additional fields are accepted. This does not admit a direct caller to the phone
or desktop route. The operator gets the desktop page, including its expiry sweep and
current reports from other computers. If the vault cannot identify this computer in
fleet mode, it refuses the operator read. An incomplete `catch_up` is not an empty list.

##### `secret.list` after the switch to fleet permissions

Once this vault uses fleet permissions (`secret.home` reports `mode: "fleet"`), the
reply keeps every member above and adds `mode: "fleet"` and `catch_up: {complete}`.
Before the switch the reply is byte for byte the one above, with neither of these two members.
Readers fail closed on a `mode` other than absent and `"fleet"`.

```text
{mode: "fleet", catch_up: {complete},
 secrets: [{...the members above, grants: [], flow_grants: [], fleet_grants: [<grant>]}],
 ssh_keys?: [{credential_id, incarnation, fingerprint, grants: [], fleet_grants: [<grant>]}],
 other_computers?: [{computer: "fed-computer:<32 hex>", secrets: [{name, sync?, local?,
   fleet_grants: [<grant>]}]}],
 shown_grants?: [{computer: "fed-computer:<32 lowercase hex>", name, grant: <grant>, can_revoke}]}
```

`grants` and `flow_grants` are always empty: the switch retires the rows they listed.
`fleet_grants` lists the grants that serve on this computer: its accepted fleet grants
for the secret, and its local `once` and `session` grants (which serve only on the
computer that settled them). `ssh_keys` lists keys with local SSH signing grants and is
omitted when there are none. `other_computers` lists the copies this vault keeps of grants
that serve on other computers, by computer and then secret name, including names this
computer has no secret for; it is omitted when there are none. Until `catch_up.complete`
is true, every `fleet_grants` is empty and `ssh_keys` and `other_computers` are absent.

`<grant>` is `{grant_id, holder, duration, expires_at_ms?, record_digest?, methods?,
local_use?, last_use_ms?, sign_in?, state, removing?}`. `grant_id` is the record id (32 lowercase hex) of a
record-backed grant, or a local grant's local id. `holder` is `{kind: "agent", agent_id,
workers}` or `{kind: "flow", flow_id, version, install_id}`; a local grant's `agent_id`
is `null` when it names no agent, and its `workers` is `false`. `duration` is `once`,
`session`, `hour`, `permanent` or `version` (a flow). `expires_at_ms` is present when
the grant has an end time. `record_digest`, present on record-backed grants only, is the
SHA-256 of the signed record, which holds no secret value. `methods` is an API key's
flow-grant methods, `local_use` a local-program grant's `{program, use, target}`, and
`last_use_ms` appears on this computer's own grants after their first served call.
`sign_in: true` marks a login's grant that also covers [pressing the website's sign-in
button](#signing-in-with-a-saved-login); it is absent on every other grant, never `false`.

On this computer's own grants `state` is `live` (it serves), `held` (accepted but
waiting: the secret changed incarnation or destination, the fleet is
[paused](#pause-after-recovery-and-adoption), or this computer was
[removed from the account](#a-computer-that-was-removed-from-the-account)) or `removed` (removal started
here and the signed revoke hasn't come back). A `removed` grant for an earlier secret of the
same name isn't listed. On another computer's grant it is `live` or
`held` only when that computer said so in a
[`federation.secret_grant_states`](#grant-states-federationsecret_grant_states) answer
within the last five minutes for that exact record id and digest. It is `removed` when a
removal has started (here with `secret.revoke_grant`, or by a verified revoke from
elsewhere) and that computer has reported `absent` for the record, or Connected Devices
relays that computer's verified result that the exact grant ended. A relayed end counts
only for that listing, and a fresh direct `live` or `held` report takes precedence. The
relayed result must name the copy's target machine (not its pairing fingerprint), be the
current verified result for a known grant with a complete target list, and say `removed`,
`expired`, `superseded` or `refused` for one of these reasons: `expired`, `signature_invalid`,
`window_too_long`, `record_invalid`, `record_not_canonical`, `payload_missing`,
`payload_not_canonical`, `payload_digest_mismatch`, `signer_form_refused`,
`fleet_scope_refused`, `signer_removed`, `keep_existing_not_covered`, `display_mismatch`,
or `window_ended`. An unavailable or unusable relay leaves the direct behavior unchanged.
This changes only what the page displays; it does not revoke a grant or supply `sync`
or `local`. The next page checks again and can show removal in progress if the current
relayed result no longer confirms that the grant ended. Everything else is
`unconfirmed`. So after `secret.revoke_grant` returns, the grant keeps its `live`, `held` or
`unconfirmed` until its computer reports it gone: that computer keeps serving it until it
has received the signed revoke. For that time the copy carries `removing: true` on every
device, and a reader offers no second removal; the member is absent otherwise. Only another
computer's grant has it. A copy is never `live` on an old or missing report. An `other_computers[].secrets[]` entry carries that computer's
last fresh report about the name: its `sync` member when the name is synced there, or
`local: true` when it is that computer's own unsynced secret. Without a fresh report it
carries neither, and readers must not take it for the same secret as a local one of that
name. Two copies with one record id and different digests are two entries.
`computer` is the pairing's fingerprint, the id of every other `fed-computer:` member. A
computer that isn't paired here now is named by its machine id, which matches no paired
computer, and isn't asked for states.
`other_computers` is sorted by `computer`, then `name`, then `grant_id`, then
`record_digest`; each `fleet_grants` is sorted by `grant_id`, then `record_digest`.

On a paired phone, trusted Desktop or operator list, `shown_grants` separately lists
grants whose signer is unknown to this vault and whose target reports them as applied.
`computer` is the currently paired target's fingerprint, never its machine ID. `name`
is the remote secret's name, not a local secret of the same name. The grant's ID and
digest identify the record, not its payload or delivery container. The entry carries
no `sync`, `local`, `local_use` or `last_use_ms`.

Here `state: "live"` means only that the target reports the grant as applied, not that
this vault verified it is serving now. This is also true with `removing: true`: this vault
has queued a removal for that grant but the target still reports it as applied.
`can_revoke` is `false` while `removing: true` is present and `true` otherwise. A checked
revoke that covers the grant suppresses the entry even while the target is offline and
the available status still says applied. A row's disappearance does not prove that the
target stopped serving, and no shown rows is not evidence that no other computer has access.

Items sort by `computer`, then `name`, `grant_id`, and `record_digest`. Only the longest
prefix that fits the ordinary local response body limit (4,194,283 UTF-8 bytes for the
entire reply including the `result` wrapper) is included. Checked rows are never trimmed
to make room. The `shown_grants` member is omitted when empty; older readers can ignore it.

`crates/credentials-module/tests/fixtures/secrets-page-fleet-v1/` pins recorded phone
and trusted Desktop samples of this reply, a `secret.revoke_grant` that removes another
computer's grant, and a `federation.secret_grant_states` request and reply.

#### `secret.delete`

Two steps, told apart by their key sets. For a secret in `secrets`, step 1 is exactly
`{name}`; it answers
`{status: "approval_required", request_id, statement_b64url, expires_at_ms}` for a delete
statement. A name with no row answers the uniform `not_found`; an unset self member id
answers `secret_setup_incomplete`. A repeat while a live delete request exists for that
incarnation and the same sync set returns the same request. A synced name whose live
versions hold different values answers
`{error:{code:"sync_conflict_unresolved",class:"permanent"}}` and no statement is
issued or stored: the person chooses a version first. This holds on every route that
asks for the statement, the phone's and the trusted desktop's alike.

The trusted desktop route may request this same statement without pairing or phone keys.
Step 1 does not delete the secret and is available even when desktop confirmation is off.
A direct caller without the required `operator_app: "alfonso-desktop"` stamp gets
the classless `operator_carrier_required` route `Error` before parameter decoding,
even for malformed parameters (see [Gates and caller matrix](#gates-and-caller-matrix)).
A paired phone without the daemon's `peer_build: "production"` route mark gets
`phone_not_attested` before the request is read.

<!-- golden:delete.request.name -->
```json
{"name":"key"}
```

<!-- golden:delete.result.statement -->
```json
{"status":"approval_required","request_id":"01HF7YAT000000000000000001","statement_b64url":"eyJtZW1iZXJfaWQiOiJmZWQtY29tcHV0ZXI6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIiLCJyZXF1ZXN0X2V4cGlyZXNfYXRfbXMiOjE3MDAwMDA2MDAwMDAsInJlcXVlc3RfaWQiOiIwMUhGN1lBVDAwMDAwMDAwMDAwMDAwMDAwMSIsInNlY3JldCI6eyJpbmNhcm5hdGlvbiI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMTQ5Iiwia2luZCI6ImFnZW50X2FwaV9rZXkiLCJuYW1lIjoia2V5In0sInYiOiJjay1zZWNyZXQtZGVsZXRlLXN0YXRlbWVudC92MSJ9","expires_at_ms":1700000600000}
```

On a paired phone or paired desktop, step 2 is `{envelope_b64url, signature_b64url}`
with a `delete` envelope (no `card_ref`).
It answers the same `{results: […]}` shape as `secret.approve`, where `granted` means the
deletion committed.

Only step 2 can delete an item. If the result is uncertain, read the list again and
compare the original incarnation, not just the name. A different item under the same
name does not prove which operation removed the old one. This also applies when the
trusted desktop confirms the deletion on the computer instead of signing it.

<a id="deleting-a-secret-ends-its-permissions"></a>**Permissions of a deleted secret.** In
fleet mode a deletion also ends this computer's fleet permissions for exactly that secret, in the
same transaction. Each one stops at once, leaves `permissions.list`, and gets one queued
whole-grant revoke, as when a person removes it. This is the same for a deletion by the
operator, by an app or by an answer from a phone, and for one that arrives by sync, where each
computer ends only its own permissions. A new value or address that arrives by sync replaces
the secret here, so it ends them too. A secret saved later under the same name starts without
permissions.

Earlier versions left such permissions behind. After each start a vault in fleet mode ends, in
the same way, those whose secret, or whose key under Sign-ins & keys, isn't saved here any more.
It waits with that until the fleet's
records have arrived, so never while the fleet is [paused](#pause-after-recovery-and-adoption).
A damaged one counts as saved.

For a synced name, step 1 issues `ck-secret-delete-statement/v2`: the same
`request_id`, `member_id`, `secret` and `request_expires_at_ms` as v1, plus
the exact reviewed `items` and `all_computers: true`. Compare only `item_id` and `version`
from each `sync.items` entry, not `owner`, `in_use` or `created_at_ms`. This includes a
synced `local_program` password in `secrets`: the deletion covers all copies of that
password, not same-named passwords in `programs_elsewhere`. A name whose versions all hold
the same value gets a statement naming every version, and its signed answer can be
`granted`. The v1 statement continues unchanged
for unsynced names. A v1 commit for a now-synced name is refused, even if it was
signed before sync. The checks run in this order: the route's admission (stamp,
phone or paired-desktop registration, production-build mark), the envelope
signature and each item's statement checks, then the synced name. If any valid
delete in the batch is a v1 statement for a name that still exists and is now
synced, the entire commit replies
`{error:{code:"statement_outdated",class:"permanent",message:"…"}}` with a fixed
message: the app must be updated and the person reviews the name again. If any
valid delete has a v2 set that is no longer current, or its secret is gone, the
entire commit replies `{error:{code:"not_found",class:"permanent"}}`. The first
refused item in the batch's order decides which of these codes is sent. If a
matching set has different values, the code is `sync_conflict_unresolved`; step 1
issues no statement over different values, so this answers a statement issued before
the values diverged, or by an earlier vault build. No
item of the batch is deleted and no observation or replay entry is written.
A v1 commit for a name that is still unsynced deletes it as before.
Sync replacement or removal retains earlier delete requests until they expire,
so a stale signature cannot authorize another item in the same batch even when
the secret's incarnation changed.
A phone that reads only v1 refuses the unknown tag and fields before signing,
so it cannot delete a synced secret until it is updated.

On the trusted desktop, step 2 is a [desktop-confirmed answer](#desktop-confirmed-answers):
`{envelope_b64url}` with the same canonical delete envelope, naming this computer. The
same statement, timing and replay checks apply, and the person's confirmation takes the
place of the signature. With `secret.desktop_confirm` off, the commit gets the uniform
`not_found`. Unstamped direct routes get the desktop carrier refusal.

<!-- golden:delete.request.signed -->
```json
{"envelope_b64url":"eyJkZWNpc2lvbiI6ImRlbGV0ZSIsImRldmljZV9maW5nZXJwcmludCI6IjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwiZHVyYXRpb24iOiJub25lIiwiZ3JhbnRfZXhwaXJlc19hdF9tcyI6MTcwMDAwMDYwMDAwMCwiaXNzdWVkX2F0X21zIjoxNzAwMDAwMDAwMDAwLCJpdGVtcyI6W3sicmVxdWVzdF9pZCI6IjAxSEY3WUFUMDAwMDAwMDAwMDAwMDAwMDAxIiwic3RhdGVtZW50X3NoYTI1NiI6ImRmNjVhZDhjZDYzYjVlYmVlODBkNTg3ZDMwNWM4ZTE5NjExMjFhMzY3MWYxZDY2NTg0MjQyNTJhZTdiZmE1ZjIifV0sInYiOiJjay1zZWNyZXQtdXNlLWVudmVsb3BlL3YxIn0","signature_b64url":"MEUCIDo_hfKhCP8-j278u87PM-UKFEFb_AoGvVbbrjXugL8YAiEA6rbPE4zDISfvxqLF96TioYQoQ__NMZZ3mLqxLZdJyoU"}
```

<!-- golden:delete.result -->
```json
{"results":[{"request_id":"01HF7YAT000000000000000001","outcome":"granted"}]}
```

##### Deleting a password saved on another computer

**When to offer it.** In Connected Devices' catalog, use the vault entry for the
computer that served the list, not the computer that owns the password. Offer the
action only if that entry offers `secret.delete` and includes
`secret-delete-elsewhere/v1` in `capabilities.provides`. The capability is static:
it describes what the build implements, not the vault's or route's current state,
and is separate from `manage-desktop/v1`. An absent capability, including when
an older transport doesn't carry it, means no button. There is no new
capability read on the vault and no extra field in `secret.list`. Also hide the
action if `sync.update_needed` is `true`, or if
`sync.items` is empty or has more than 256 items. An older vault on an admitted
route rejects the new parameters with `invalid_params`; never probe for support
with a delete request, and never retry a refused request as `{name}`. That form
deletes only from `secrets`, which may hold a different password with the same name.

**Step 1.** Send `secret.delete` to the vault that listed the entry with exactly
`{name, computer, items: [{item_id, version}, …]}`. Copy `computer` exactly from
`programs_elsewhere` (`fed-computer:` followed by 32 lowercase hex digits) and
the name from the selected password, using the
[usual secret name rules](#phone-operations-closed-key-sets-and-golden-examples).
Project **every** `sync.items` entry to `item_id` and `version`; leave out `owner`,
`in_use` and `created_at_ms`. Send 1–256 unique item ids (each 32 lowercase hex
digits), with integer versions from 1 to 9007199254740991, in any order. The vault
sorts by item id in ascending byte order. Null or malformed values, duplicate item
ids, extra members (including in an item), or supplying just one of `computer`
and `items` are `invalid_params`; existing length limits still give `limit_exceeded`.
None of these requests can fall back to a local delete.

The vault resolves the listed id the same way as the list: the current roster
when available, then a live stored pairing (the lowest fingerprint if several),
then the machine id. The roster is requested only when the list would request
it: an asker is available and the vault is listing signed copies of current fleet
permissions for other computers after catch-up. Sealed password copies alone do
not cause a roster read. If the read fails or times out after two seconds, the vault
uses stored information. It doesn't contact the password's computer or refresh
its permissions to prepare the delete.

After the usual admission, parameter and self-member checks, the vault checks
the target in this order:

1. An ambiguous computer id is `not_found`, even if the second machine has no
   password of that name. A live stored pairing can conflict even if it is not
   that machine's lowest fingerprint; an unpaired machine with a password held
   here and the same machine id can also conflict. Removed pairings don't count.
2. No selected computer, the vault's own machine, or a local row for the selected
   address (including a row kept from another computer) is `not_found`.
3. If a vault update would make waiting data at that address readable, the reply
   is `sync_update_needed`, even if no version there is readable or listed.
4. A missing password or a well-formed set that isn't the complete current set
   is `not_found`. Different values in that set don't block the delete: none is kept.

An unset self member id gives `secret_setup_incomplete`. Success has the same
`approval_required` reply as the local form, but with a v3 statement. A repeat
for the same live target, serving member and complete reviewed set returns the
same request and exact statement bytes, without extending the ten-minute expiry.

**The v3 statement.** `ck-secret-delete-statement/v3` uses the
[canonical statement and envelope encodings](#signed-statement-and-envelope).
It is v2 with a new tag and an exact `secret` object that names the target
computer in place of `incarnation`. The complete shape, with placeholder values:

```json
{"all_computers":true,"items":[{"item_id":"<item id>","version":1}],"member_id":"<serving vault>","request_expires_at_ms":1700000600000,"request_id":"<id>","secret":{"computer":"<listed computer>","kind":"local_program","name":"<name>"},"v":"ck-secret-delete-statement/v3"}
```

Use the exact canonical bytes, including member order in the nested objects
and the sorted item set. Unknown or duplicate keys and noncanonical bytes
are invalid. There is no `incarnation`, `asking_member_id`, display name or
password material. `member_id` is the vault that issued and checks the request,
not the password's computer; the writer of an item is not the target either.
V3 is only for deleting the named other computer's local-program password,
never for use approval. A synced password in `secrets` still uses v2.

**Step 2.** Use the same `ck-secret-use-envelope/v1` with `decision: "delete"`,
`duration: "none"`, and `grant_expires_at_ms` equal to the request's expiry.
The v3 request must be the **only** item. Send the normal signed answer on the
paired route, or the normal [confirmed answer](#desktop-confirmed-answers) on the
trusted desktop. Both steps keep the existing admission and home-role checks.
Paired routes check the caller's current pairing via `callosum.paired_devices_read`
on both steps; failure to get that answer is `pairing_unavailable`, distinct from
an unavailable roster or name for the target. The key proof for Android and
paired desktop applies to both the statement request and the signed answer,
including a retry. There is no tap approval or `operator.op` shortcut.

The paired delete envelope's `device_fingerprint` is the 32-hex fingerprint of
the paired route, with the [signature](#secretphone_keys_register) from the approval
key registered for that route's current pairing. Do not use a different vault's
[`approver.sign`](#this-computers-approval-key-in-the-vault) for this route. That
signer requires the 64-hex SHA-256 fingerprint of its key, not the paired route id.
Even if the key is registered, its envelope gets `approval_invalid` on a paired
delete, for both v2 and v3. Never rewrite a signed fingerprint. The trusted desktop
on the listing vault instead confirms locally with the vault's own computer
fingerprint. The vault refuses local confirmation with `not_found` when
`secret.desktop_confirm` is off.

The commit checks the pinned address from step 1, never resolves a new target
from a roster, and applies these outcomes in order:

| Condition | Reply |
| --- | --- |
| Route admission or signature fails | Existing refusal, unchanged. |
| Exact envelope already answered and its reply is still kept | Return the kept reply; no new deletion. |
| More than one envelope item and any is v3, in any position | Every item is `refused` with `approval_invalid`, before per-item sync checks or a prompt. |
| Request unknown, expired or consumed (including by another envelope), or statement check fails | That item is `refused` with `approval_invalid`. |
| The pinned address is this computer's own or has a local row | Whole reply: `not_found`. |
| A vault update would make data at the pinned address readable, with or without a readable version beside it | Whole reply: `sync_update_needed`. |
| Password gone, items changed, or another machine now conflicts with the statement's id | Whole reply: `not_found`. |
| Store or I/O error | Existing store error, not absence. |
| Otherwise, including while sync is off | `granted`. |

An item counts as v3 as long as its stored request row holds a v3 statement,
even if that request is expired, consumed or otherwise invalid. Once cleanup
removes the row, the request is unknown. Unpairing alone doesn't invalidate the
pinned target. If removal drops a reviewed item or transfers it under a new id,
the set no longer matches: refresh the list and review again. A contradictory
local mapping still refuses even if the pinned machine also has the signed id.

No refusal deletes a password, ends a permission, audits a deletion or consumes
the request. Whole-reply `not_found` and `sync_update_needed` from the address
and version checks store no pairing observation or replay entry. Other refusals
keep the existing route-specific bookkeeping: paired routes retain their usual
observations and kept per-item refusals (including a mixed envelope) for exact
resends in the issue window; the trusted desktop has no pairing observation and
stores nothing for a refusal.

**What is deleted.** The listing vault removes its copies of the password at
that address and queues versioned sync deletion notes in the same transaction.
It consumes that request and writes one deletion audit entry for the checked
actor and address, with the hash of the accepted envelope. It does not
touch a local namesake or its grants, or change the actual operating system
password. When another vault receives a note, it deletes only a covered version
and ends that version's permissions in the normal way. The target needn't be
online for approval. A newer password saved offline is not covered; it survives
and can appear in the list again. With sync off on the listing vault, its copies
still go and the notes wait until sync is on again. Success doesn't promise
delivery to an unpaired computer or deletion of an unseen newer version.

The [recorded samples](../crates/credentials-module/tests/fixtures/secret-delete-elsewhere-v1/README.md)
include both list modes, attested Android and paired desktop answers, trusted
desktop confirmation, and stale, unreadable and replay cases. They include the
exact statement and envelope bytes, and a derived example of an entry without
the catalog capability.

##### Confirming a delete on another computer

The trusted desktop and the vault-held signer use the question
"Delete all synced copies of the saved password sudo for Birch?" An app that signs
with its own system key renders from the verified statement bytes and its own trusted names.
There is one "Verify it's you" on the approving device; the serving vault
doesn't prompt again for an already signed delete. The question doesn't mention
the serving vault, count a local namesake's grants or say whether the versions
hold different values (the list's `sync_conflict` says that).

For a valid v3 question, the vault that asks looks up `secret.computer` by its
full id in the trusted local Connected Devices roster (`callosum.computers_read`),
including the local computer. It does not look up the writer, use a caller's name,
or contact the target. The name decorates the verified id; it never authorizes or
selects the target. The lookup takes at most two seconds and stops at the earlier
of the request expiry and the end of the envelope's issue window. At the cutoff
there is no question or usable approval: the trusted desktop gives its usual
late `approval_invalid` refusal and `approver.sign` gives `text_not_signable`.
Old statements, replayed replies and envelopes mixing v3 with another item do
not cause this lookup.

- **Name alone** (`for Birch?`) when the exact target has a safe name known to be unique.
- **Name and full id** (`for Birch (<id>)?`) when another computer, including this
  one or one without a usable fingerprint, shares the name ignoring case after
  display cleaning. Also show both if uniqueness can't be checked: `self` is
  missing, `self` or a list element isn't an object, or any of them has a
  non-string `name`. An absent or empty name doesn't count as a duplicate.
- **Full id alone** (`for <id>?`) when the lookup fails or times out before the
  cutoff, the reply has no usable `computers` array, or the exact id has no
  usable name. This includes names changed by display cleaning, characters
  barred by the display checks, names that are themselves computer ids (with or
  without `fed-computer:`, in any case), and conflicting names or machine ids
  among entries for the exact id. On the trusted desktop it also includes a
  roster entry that names a different machine from the pinned one. Never fall
  back to a historical name or use a different computer's name after unpairing.

The password name and any displayed id are always whole; only the computer
name can be shortened, with the visible cut used for other approval text, to
fit 200 characters. The friendly name is a snapshot for the question, not part
of the statement. A rename alone doesn't invalidate confirmation. The trusted
desktop rechecks the full-id summary, pinned target and reviewed versions at
commit, without looking up the display name again.

#### `secret.revoke_grant`

Request `{grant_id}`. Unsigned, because it only removes access. Reply `{outcome}`:
`revoked`, or `not_found` for an unknown or expired grant.

In fleet mode a grant of this computer stops serving before the reply. For a grant of
another computer `revoked` means that the removal has started: the vault queues one signed
revoke for the whole fleet, and the other computer stops serving the grant when it receives
it. `secret.list` shows that. Repeating the call for such a grant answers `revoked` again
and queues nothing new. If Connected Devices refuses the queued revoke, the removal ends
without effect and can be started again.

For a row from `shown_grants`, send the distinct request
`{shown:{grant_id,computer,record_digest}}`. Do not send an outer `grant_id` or any other
members. Use the row's exact values: `grant_id` is 32 lowercase hex digits,
`record_digest` is 64 lowercase hex digits, and `computer` is `fed-computer:` followed by
32 lowercase hex digits. A local grant ULID is not accepted in this form. Null, missing,
extra, and duplicate fields are invalid. Never retry a shown request as `{grant_id}`,
even on a vault that does not understand the shown form.

The vault checks fresh Connected Devices status for all retained versions of the ID,
then checks the current pairing. Only the matching report of application, with all other
retained versions ended, can start a removal. The ordinary `{"outcome":"revoked"}` means
that removal has **started**, or that it was already open. The signed revoke covers the
whole grant ID in the fleet, including later versions; it is not a signature over the
requested digest. Neither the reply nor a row's disappearance proves that the other
computer, which may be offline, has stopped serving the grant.

`{"outcome":"not_found"}` and `{"error":{"code":"pairing_unavailable","class":"transient"}}`
both mean this attempt started no removal. Neither rules out an earlier attempt.
For example, the row can become ineligible, the target can
become unpaired, or Connected Devices can fail to return usable evidence. The ordinary
phone admission rules and their refusals still apply and take precedence.
With either request form, `store_error` or a lost reply leaves the outcome uncertain.

The trusted desktop uses [`admin.secret_revoke_grant`](#adminsecret_revoke_grant-shown-form)
through `operator.op` instead of this phone method.

<!-- golden:revoke_grant.request -->
```json
{"grant_id":"01HF7YB0000000000000000001"}
```

<!-- golden:revoke_grant.result -->
```json
{"outcome":"revoked"}
```

### `secret.use`: the sender contract

Only `reserved:aft` and `reserved:cerebellum` may call `secret.use` for a Fonso scope, and
`reserved:basal` for a flow run (see "Flow secrets" below); every other caller gets the
uniform `not_found` before its params are read. AFT receives only API keys and Cerebellum
only site logins; basal receives both kinds.

**Request** `{name, coverage?, stamp, target}` for a Fonso caller:

* `name`: the secret name, grammar as above.
* `coverage?`: `"scope"` (the default when omitted) or `"agent_and_workers"`. Coverage
  only shapes a new approval: `agent_and_workers` is valid only when the mapped asking scope
  is a Head (an Ephemeral that maps to its Head qualifies). In fleet mode it adds one choice
  to the card, after all those that the card has anyway: a lasting permission that also
  covers the Fonso's workers. Before the switch to fleet mode it is served as `scope`,
  because such a permission would be the only choice there. A vault that does this declares
  `secret-workers-choice/v1` under `capabilities.provides`. Send `agent_and_workers` only
  then: an older vault before the switch offers nothing but `permanent` for it. Grant lookup
  always uses every live grant.
* `stamp`: the `ScopeStamp` of the call being served, passed on exactly as subc delivered
  it on that call's route bind. The vault cannot verify it and trusts the two senders to
  relay it unchanged; it takes the asking scope from nowhere else.
* `target`: for an API key `{scheme, host, port?, path, query?}`, with `port` an integer that
  defaults to 443; for a login `{origin}`, the frame's origin string.

There is **no Fonso name parameter**. A sender holds no trusted human-readable name for
a Fonso, and the approval statement is signed, so the vault names the Fonso only by the
stamp's `attributes.agent_id`, or `attributes.on_behalf_of_agent` for a Worker. Showing
a person-readable name for the Fonso is the approval card's job (Cingulate's), not the
vault's. A request that still carries `display_name` is refused with `invalid_params` as
an unknown key.

**Stamp grammar**, from subc-protocol's `ScopeStamp` (`crates/subc-protocol/src/scope.rs`
in the subconscious repository, at the version locked in `Cargo.lock`):

| Field | Required | Shape | Used for |
|---|---|---|---|
| `owner` | yes | principal object: `{"kind":"reserved","module_id":…}`, `{"kind":"direct"}` or `{"kind":"unverified"}` | the asking scope's owner, rendered `reserved:<module_id>`, `direct` or `unverified` |
| `ref` | yes | string | the asking scope's ref |
| `scope_epoch` | yes | integer, at most 2^53 − 1 | the asking scope's epoch |
| `kind` | yes | `"head"`, `"worker"` or `"ephemeral"` | the mapping rule |
| `owner_authorized` | yes | boolean | required by the decoder; grants no authority here |
| `parent` | no | `{owner, ref, scope_epoch}`, with `owner` a principal object as above and `scope_epoch` at most 2^53 − 1 | Ephemeral mapping and Worker-under-Head coverage |
| `parent_state` | no | `"linked"`, `"pending"` or `"ended"`; only `linked` counts as live | as `parent` |
| `attributes` | no | object with optional `agent_id`, `on_behalf_of_agent`, `delegates`, `flow_id`, `run_id`; unknown attribute keys are refused | `agent_id` (or a worker's `on_behalf_of_agent`) names the Fonso in statements and the permissions listing; a present `flow_id` (a flow-read scope) maps to nothing |
| `workdir`, `project_id`, `expires_at_ms` | no | as subc defines them | ignored |

Other top-level stamp keys are ignored, as subc's decoder does. A stamp missing any required
field answers `not_found` with reason `no_fonso`; a stamp whose fields are present but malformed is
`invalid_params`. Mapping uses only the stamp: a Head or Worker maps to itself; an
Ephemeral maps to its parent (as a Head) only when `parent.owner` is
`reserved:prefrontal` (the module's id before its rename, `reserved:prefrontal-core`, maps
to nothing), `parent_state` is `linked` and `parent.scope_epoch` equals the
stamp's `scope_epoch`; anything else, and every flow-read scope, maps to nothing
(`not_found`, reason `no_fonso`). A Worker is also served by an `agent_and_workers` grant on Head H when its
stamp's parent has H's owner and ref, `parent_state` `linked` and an equal epoch.

**Target rules.** A stored API-key scope matches only scheme `https` on exactly the port of
its rule, which is 443 unless the rule names another one: a request for 443 never matches a
rule for 8443, nor the other way round. The
scheme's grammar is checked first (lowercase letters, digits, `+`, `-`, `.`; anything else
is `invalid_params`), but another scheme or port is not a grammar error: it can never
match, so for a named secret it is answered `not_found` with reason
`other_destination`. The host is lowercase ASCII
(IDN as A-labels) with no trailing dot, or an IP address in its one spelling, IPv6 without
brackets, and must equal the record's host. An address the rules refuse, such as
`127.0.0.1`, is `invalid_params`.
The path starts with `/` and holds only RFC 3986 pchar bytes and `/`. Send the query
separately as `target.query`, and omit the fragment; a path with `?` or `#` is
`invalid_params`. Refused, never normalised: a raw `\`, space, control byte or byte ≥ 0x80; a percent-escape (either
case) that decodes to `/`, `.`, `%`, `\`, `;`, a byte below 0x21 or a byte at or above
0x7F; a segment whose part before the first `;` is `.` or `..`; an empty segment except
one trailing `/`. A path matches a stored prefix when it equals it or starts with prefix +
`/`, compared on raw bytes. A login origin is canonical `https://host` with port 443
omitted, so `https://x.test:443` equals `https://x.test`.

`target.query` is the raw query string without its leading `?`. Omit the field when
there is no query. If present, it must be a string of 1–2,048 printable ASCII bytes
(`0x21`–`0x7E`), with no `#` and no leading `?`. An empty string, `null`, any other
invalid value, or a query on a login or local-program target is `invalid_params`.
The query does not participate in secret coverage, approval or grant matching.
The vault advertises `secret-use-query/v1` in its manifest to declare this support
for HTTP `secret.use` targets, including both flow-run entry selectors.

<!-- golden:use.request.api_key -->
```json
{"name":"key","coverage":"scope","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"scheme":"https","host":"x.test","port":443,"path":"/repos/a/issues/1"}}
```

The same call with `coverage` and `port` omitted is equivalent:

<!-- golden:use.request.api_key.defaults -->
```json
{"name":"key","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"scheme":"https","host":"x.test","path":"/repos/a/issues/1"}}
```

A forwarded-mode login request from a Worker whose parent is a live Head. In fleet mode,
the Worker must name the agent in `attributes.on_behalf_of_agent`:

<!-- golden:use.request.site_login -->
```json
{"name":"login","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"W","scope_epoch":7,"kind":"worker","parent":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7},"parent_state":"linked","attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"origin":"https://x.test"}}
```

**Replies.** Release and approval replies are `Response` results:

API key released to AFT, `{status: "released", kind: "agent_api_key", key_b64url,
location}`; `location` tells AFT where to put the key and took no part in matching:

<!-- golden:use.result.released.api_key -->
```json
{"status":"released","kind":"agent_api_key","key_b64url":"c2stZXhhbXBsZQ","location":"header:X-Api-Key"}
```

Login released to Cerebellum, `{status: "released", kind: "site_login", username,
password, totp?}`; `totp` is the current code, present only when the record holds a TOTP
seed. The seed itself never leaves the vault.

<!-- golden:use.result.released.site_login -->
```json
{"status":"released","kind":"site_login","username":"alice","password":"correct horse","totp":"123456"}
```

In fleet mode this reply also has `"sign_in": true` when the person's yes covers pressing the
website's sign-in button; see [below](#signing-in-with-a-saved-login). It is absent otherwise,
never `false`.

In forwarded mode, when no live grant covers the call: `{status: "approval_required", request_id,
statement_b64url, expires_at_ms}`. The sender shows nothing from it to the model; the
statement goes to the approval card, and the sender retries `secret.use` after the phone
answers. `approval_required` does not mean any phone can currently approve: it is returned
whether or not one is registered and paired. An uncovered call matching a live request on
(incarnation, mapped owner, kind and ref, coverage) gets that request back unchanged,
whatever its path. How long the request waits is under
[How long a request waits](#how-long-a-request-waits).

<!-- golden:use.result.approval_required -->
```json
{"status":"approval_required","request_id":"01HF7YAT000000000000000001","statement_b64url":"eyJhZ2VudF9pZCI6ImFnZW50LUEiLCJjb3ZlcmFnZSI6InNjb3BlIiwiZHVyYXRpb25zIjpbIm9uY2UiLCJob3VyIiwic2Vzc2lvbiIsInBlcm1hbmVudCJdLCJtZW1iZXJfaWQiOiJmZWQtY29tcHV0ZXI6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIiLCJyZXF1ZXN0X2V4cGlyZXNfYXRfbXMiOjE3MDAwMDA2MDAwMDAsInJlcXVlc3RfaWQiOiIwMUhGN1lBVDAwMDAwMDAwMDAwMDAwMDAwMSIsInNjb3BlIjp7ImVwb2NoIjo3LCJraW5kIjoiaGVhZCIsIm93bmVyIjoicmVzZXJ2ZWQ6cHJlZnJvbnRhbC1jb3JlIiwicmVmIjoiSCJ9LCJzZWNyZXQiOnsiaW5jYXJuYXRpb24iOiIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE0OSIsImtpbmQiOiJhZ2VudF9hcGlfa2V5IiwibmFtZSI6ImtleSJ9LCJ1c2UiOnsiaG9zdCI6IngudGVzdCIsImxvY2F0aW9uIjoiaGVhZGVyOlgtQXBpLUtleSIsInBhdGhfcHJlZml4IjoiL3JlcG9zL2EifSwidiI6ImNrLXNlY3JldC11c2Utc3RhdGVtZW50L3YxIn0","expires_at_ms":1700000600000}
```

In fleet mode, an eligible call with no live grant replies
`{"status":"approval_required","request_id":"<id>","expires_at_ms":<ms>}`. The vault files
the card itself through `consent.request` as `reserved:claustrum`; callers never receive or
file a fleet statement, so there is never a `statement_b64url`. The two members name the
open card: `request_id` is its request, and `expires_at_ms` is when it ends. While the
person's answer is being checked the card is still open, and `expires_at_ms` can be the
later time by which that answer must have arrived. Both members are present, or neither.
Neither means that no card was saved for the call: the person's group of computers has no
name on this vault yet, the caller's stamp is older than one the vault has already seen, or
this computer has no machine id. When the card [after a
join](#keeping-permissions-after-a-join) already asks to keep this key for the same Fonso,
the two members name that card, and the vault files no other. The same reply answers `secret.ssh_sign` and a local
program such as `sudo`.

<a id="how-long-a-request-waits"></a>**How long a request waits.** `expires_at_ms` is the
`request_expires_at_ms` of its statement:

| Request | It ends |
|---|---|
| an API key or a site login, on the vault's own card without a permission from a signed record (`secret_use`): a worker's | after 24 hours |
| an API key or a site login in forwarded mode, whose caller declares `secret-card-day/v1` | after 24 hours |
| an API key or a site login in forwarded mode, whose caller doesn't declare it, or on another computer | after 10 minutes |
| an API key or a site login, on a card that also offers lasting permissions (`grant` with `alternatives`): a Fonso's own | after 10 minutes |
| `secret.ssh_sign`, `sudo`, `secret.prepare_delete` | after 10 minutes |
| an automation's ([flow secrets](#flow-secrets-install-approval-run-time-use-and-revocation)) | after 24 hours |

- *Why a card with lasting permissions ends after ten minutes.* The vault prepares the signed
  record of each lasting choice when it files the card, and "For an hour" is one of them. Its
  hour begins at the filing, so an hour later the card would offer a choice that gives nothing.
  "Once" and "For a day" have no prepared record: the device signs their time with the yes. These
  cards can wait for a day when "For an hour" works in the same way. That isn't built yet.
- *`secret-card-day/v1`.* In forwarded mode the calling module files the card. A module declares
  the capability in `capabilities.provides` when that card stays open after the call has ended.
  An older module withdraws its card then. Approvals knows the withdrawn card by the request's
  id and refuses to file another one, so every repeat of the call would fail until the request
  ends. The vault reads `catalog.list` once before it makes a new request for `aft` or
  `cerebellum`, never for a repeat, and waits at most 500 ms. No answer means ten minutes. For
  a call that another computer forwards it can't know what that computer's module does, and
  uses ten minutes.
- A request keeps the end it was made with, also when a module or Approvals is replaced, when
  the vault restarts, and when Approvals [has lost the card](#cards-that-approvals-has-lost).
- A permission from a late yes is as long as from an early one: "Once" ends 10 minutes after
  the yes and "For a day" 24 hours after it. If the secret was changed, deleted or marked
  corrupt in the meantime, or the caller's scope has a newer epoch, the yes gives nothing.
- A permission that the person removes between the question and the yes doesn't take the new
  one with it.

The [recorded card and its late answers](../crates/credentials-module/tests/fixtures/secret-card-day-v1/README.md)
are for the apps.

Repeating a call while its card is open files no second card and names the same
`request_id`. For an SSH signature or `sudo`, that means the same use: the same program,
target, command and working directory, and for SSH the same key.

**How a caller waits.** It repeats the same call about every 2 seconds. The wait ends with
`released` (`signed` for `secret.ssh_sign`), with `pending_limit` and `reason: "declined"`,
or when the request runs out. When `request_id` changes, the earlier card is over and this
call has filed the next one. At or after the last `expires_at_ms` the caller got for the
earlier card, that means that the request ran out, and the caller stops. Before that end the
caller goes on and waits for the new card, which the person sees: for example, two commands
of one chat waited for the same card, the person said "once", and the other command used that
permission up. A module that waits this way declares `secret-use-fleet/v1` in
`capabilities.provides`. A vault moves to fleet mode only when AFT, and Cerebellum where it
is installed, declare it (see [Secrets switch admin
operations](#secrets-switch-admin-operations)). The [recorded
calls](../crates/credentials-module/tests/fixtures/secret-use-fleet-v1/README.md) hold each
of these ends.

<a id="open-request-limits"></a>**Too many open requests.** A scope can have 8 open requests
and the vault 256. In fleet mode, a new request at a limit takes the place of the oldest open
one that no call has asked for during the last 30 seconds: of the same scope at the first limit,
of all at the second. That one ends like a request that ran out, and the vault withdraws its
card at Approvals. A program that asks for it again gets a new request. A request whose yes is
still being checked never gives way. During the first two minutes after a start, or after the
computer woke up, none does, because the programs that wait couldn't ask before.

In forwarded mode no request gives way. The caller filed the card and doesn't repeat its call
while it waits, so the vault can't tell a card that the person is looking at from a forgotten
one, and can't withdraw it. A yes would then be lost. The new request is refused instead.

When no card can be filed, the call is refused `pending_limit` instead of answering
`approval_required`: when no open request can give way at a limit, and for 60 seconds after the person
declined a card for the same Fonso and secret (SSH and `sudo` included). After those 60
seconds a new call files a new card with a new request id; the declined request stays
declined. The refusal carries no time to wait. Within those 60 seconds it has
`"reason":"declined"` beside `code` and `class`, for `reserved:aft` and
`reserved:cerebellum` only, on `secret.use` and `secret.ssh_sign`. At a limit there is
no `reason`. A vault in forwarded mode and a home that answers another computer never send
it.

<a id="signing-in-with-a-saved-login"></a>**Signing in with a saved login.** After a yes to
"use this secret" the browser may fill in a login, but it asks the person again before it
presses the website's sign-in button. A card can cover both, so that the person is asked once.
What is signed then says so:

- A lasting choice signs a row with the action `sign_in`, "Sign in with this login", in the
  place of `use`. Both are in the
  [secret vocabulary v1.1](../test-vectors/secret-vocabulary-v1.1/README.md). A row has exactly
  one of them.
- "Once" and "For a day", and every choice of a worker's card, sign the
  `ck-secret-use-statement/v4` with the member `"sign_in": true`.

All choices of one card cover the same. Only a login (`site_login`) of a Fonso or its workers
can cover signing in. The row for an API key, and an automation's, always has `use`, and a
delivered record with `sign_in` on any other row is refused `display_mismatch`. A record whose
action isn't the one that the card asked for is refused `not_prepared`.

*Which card is sent.* The vault decides when it sends the card to Approvals for the first time.
The card covers signing in only if all three are true:

1. The installed `cingulate` declares `secret-sign-in/v1` in `catalog.list`.
2. The installed `cerebellum` declares `saved-login-sign-in/v1` in the same `catalog.list`. It
   says that this version reads `sign_in` in the reply that releases a login.
3. `consent.app_features {features: ["grant-card", "grant-card-secrets",
   "grant-card-alternatives", "secret-use-envelope", "secret-sign-in"]}` names at least one app,
   and `secret-sign-in` is in no app's `lacks`.

The vault makes both calls at the same time and waits at most 3 seconds for the answer about the
apps. No
answer, a refusal or a reply that it can't read counts as a no, and the card asks for `use` as
before. A repeated filing always sends the bytes of the first one.

*What the browser learns.* A released login has `"sign_in": true` if the permission that the
vault released it on covers signing in: the row's action for a lasting permission, the
statement's member for "Once" and "For a day". This includes the one use that a "Once" is spent
on. If several permissions cover the use, one that covers signing in is enough, except that a
"Once" is not spent while a lasting permission covers the use. The browser reads the member in
each reply and keeps it for that sign-in only. Without the member it asks the person before it
presses the button. The member is always absent in forwarded mode, for automations and when
another computer releases the login.

A permission can be older than the installed browser module, for example after that was put back
to an earlier version, which would refuse a reply with a member it doesn't know. So the vault
reads `catalog.list` each time before it answers with the member, and leaves the member out
unless `cerebellum` declares `saved-login-sign-in/v1` there. It waits at most 500 ms, and no
answer counts as a no. The login is released all the same, and a "Once" is used up. The
permission stays as it is, so the member comes back with a module that declares it.

*Older permissions.* A permission from a card that spoke only of using the secret never covers
signing in later, whatever Approvals and the apps can show by then, and the vault files no new
card for it. The person removes it and allows the login again. Both kinds have the same row
key, and are listed, removed and end alike.

[Recorded replies](../crates/credentials-module/tests/fixtures/secret-sign-in-release-v1/README.md)
for the browser module and the apps, and the
[cards as Approvals recorded them](../crates/credentials-module/tests/fixtures/cingulate/secret-sign-in-v1/README.md).

**When the program stops asking.** A program that waits for the answer repeats its call
every few seconds. When no call has asked for an open card for 30 seconds, the vault sends
`consent.detach` with `{"elicitation_id":"<id>"}` for it. Approvals then tells the chat
that asked when the card is answered or expires. This covers every card of this section: a
Fonso's, a worker's, `sudo` and SSH.

- The vault sends it only when `cingulate` declares `consent-detach-vault/v1`, on the route
  that files these cards.
- It sends it once for each card. A failed call is repeated about every 10 seconds while the
  card is open. The refusals `elicitation_requester_refused`, `elicitation_not_found`,
  `elicitation_not_owner` and `elicitation_invalid_request` are not repeated.
- The times are kept in memory. After a start of the vault every open card counts as just
  asked for, so Approvals can get the call a second time, which changes nothing there.
- A later call for the same use still finds the open card. It files no second card and does
  not take the `consent.detach` back.
- If the card was already settled, the reply is its record. The vault applies it like the
  same record from `consent.answers`, and an answer that comes on both ways counts once.

The vault sends no `consent.detach` for its other cards: permissions for bots, access
requests of plugins and the re-approval card of the secrets switch. Cards for automations
and connections are filed by other modules. See the [samples from
Approvals](../crates/credentials-module/tests/fixtures/cingulate/vault-late-answers-v1/README.md).

<a id="cards-that-approvals-has-lost"></a>**When Approvals has lost a card.** If Approvals
returns to an earlier copy of its store, it no longer knows the cards filed after that copy.
The vault then files them again. This
covers every card it keeps in its store: the cards of this section, access requests of plugins,
permissions for bots, the card after a join and the re-approval card of the secrets switch.

- The vault checks once after it has opened a new connection to Approvals, which includes its own
  start, and after it has read `consent.answers` to the end on that connection. It sends
  `consent.get` with `{"elicitation_id":"<id>"}` for each open card, and nothing when no card is
  open.
- A record as the reply changes nothing. If the card is settled, `consent.answers` brings the
  answer.
- `elicitation_not_owner` means that Approvals doesn't have the card. If the request still waits
  and still has this card, the vault forgets the id and files the same request again, with the
  same bytes and the same `dedup_key`. The request's deadline stays as it was.
- `elicitation_not_found` means that the card closed more than a day ago or was acknowledged. The
  vault reads `consent.answers` once more. If the end isn't there, the request is over without an
  answer. After a join, a new card then follows an hour later at the earliest, as after a card
  that ran out.
- Any other refusal, a `transient` one or no reply leaves the card as it is. The vault asks about
  these cards once more a minute later, and after that with the next connection.

An earlier copy also has a lower position in `consent.answers`. The first page of a read may
therefore have a `cursor` behind `since`: an empty last page, or any page with records. The vault
takes it, and goes on from that `cursor`. Approvals gives every later answer a higher number, and
an answer that comes a second time changes nothing. An answer given between the undo and this
read can lie behind an empty last page; the `consent.get` above finds that card as settled or
closed. The following pages of the same read have to go forward.

The card for a passkey recovery file isn't checked. It exists only in memory and for ten minutes,
while the person waits at the computer.

The vault deletes a closed card and its request 30 days after its deadline. It keeps the
prepared record behind a permission that is still accepted or that a recovery has yet to
receive again. An answer that arrives later grants nothing.

A fleet call
whose stamp names no Fonso is refused `not_found` with reason `no_fonso`.

**Why a use was `not_found`.** The vault that serves the secret adds `reason` beside
`code` and `class` when it refuses `reserved:aft` or `reserved:cerebellum` with
`not_found` on a `secret.use` for a Fonso scope. `code` and `class` are the ones a reader
that ignores `reason` already handles. The list is closed:

| `reason` | Meaning |
|---|---|
| `unknown_name` | No saved secret with that name can be used by this caller: there is none, it is a kind this caller never receives (AFT a login, Cerebellum a key), or its record is damaged; the three answer alike, so the caller never learns that such a secret exists. |
| `other_destination` | The secret exists and is a kind this caller receives, but its approved host, path, origin or local-program target does not cover the target, including a scheme or port that can never match. |
| `no_fonso` | The stamp cannot be mapped to an asking scope, or in fleet mode names no Fonso. |
| `computer_removed` | Fleet mode only. No permission covers this use here, and this computer was [removed from the account](#a-computer-that-was-removed-from-the-account). No card asks for one, because a lasting yes would not count here. Repeating the call doesn't help until the computer is back. |

<!-- golden:use.result.not_found.other_destination -->
```json
{"error":{"code":"not_found","class":"permanent","reason":"other_destination"}}
```

A request without `name` that selects no secret is `unknown_name` whatever its target,
because it named no secret whose destination could be wrong. `reason` is absent:

* for every other caller, including a flow run from `reserved:basal`, and for every other
  operation, `secret.ssh_sign` included; those keep the uniform `not_found`;
* when `reserved:cerebellum` sends a form only `reserved:aft` may use: a target-only
  request or a local-program target;
* when this vault forwarded the call to another computer's vault. The home sends the
  uniform `not_found` and the asking vault relays it unchanged.

A reader that finds no `reason`, or one it does not know, treats the refusal as the plain
`not_found`. `ck auth events` keeps the finer refusal details listed under "Refusal
details" below. The [recorded requests and
replies](../crates/credentials-module/tests/fixtures/secret-use-reason-v1/README.md) hold
one case per reason for each of the two callers.

**Ordered checks and refusals.** Checking stops at the first failure.

| Step | Condition | Answer |
|---|---|---|
| 1 | caller is not AFT or Cerebellum | uniform `not_found` |
| 1 (fleet) | a decoded agent-call stamp names no Fonso | `not_found`, reason `no_fonso` |
| 2 | name, coverage value or target grammar invalid; unknown or missing key; malformed stamp | `invalid_params` Error frame |
| 2 | a name or other length over its limit | `limit_exceeded` (`context_overflow`) |
| 3 | the stamp maps to nothing, or lacks a field the mapping needs | `not_found`, reason `no_fonso` |
| 3 | `agent_and_workers` for a mapped scope that is not a Head | `invalid_params` Error frame |
| 4 | unknown name, `corrupt` record, sealed-scope mismatch, or kind not released to this sender | `not_found`, reason `unknown_name` |
| 4 | target mismatch | `not_found`, reason `other_destination` |
| 5 | a live grant covers the call | `released` |
| 6 (fleet) | this computer was [removed from the account](#a-computer-that-was-removed-from-the-account) | `not_found`, reason `computer_removed`; no card is filed |
| 6 | this vault's member id is unset | `secret_setup_incomplete` (`permanent`) |
| 6 | otherwise | `approval_required`, or `pending_limit` (`transient`) at [a limit](#open-request-limits) of 8 open requests per mapped scope or 256 in total where none gives way, or in fleet mode within 60 seconds of a decline (reason `declined`) |
| any | a store failure or failed release-audit commit | `store_error` (`transient`); nothing is released and no `once` grant is consumed |

Steps 1 to 4 create no pending request. Two disclosures to the trusted sender are
accepted: `approval_required` confirms that the name, kind and target it supplied exist,
and `other_destination` confirms that the name exists as a kind it receives.

### `secret.targets`

Code Tools decides at the start of a connection whether to look inside, and does so on port
443 alone; databases and mail on other ports pass through untouched. With the key names in
a command it asks which other targets it should look into.

Request `{names: [name, …], stamp}`: at most **64** names, each a valid secret name, and the
stamp of the asking Fonso as in `secret.use`. Reply `{targets: [{host, port}, …]}`: the
targets of the named API keys whose rule names a port, sorted by host and then port, each
once. A wildcard rule stands as its `*.` host, and IPv6 has no brackets. An IP address on
443 isn't listed.

A name counts exactly when `secret.use` would accept it for AFT and this stamp up to the
permission check. That includes a key for which the Fonso has no permission yet: Code Tools
looks into a connection only if its target is listed, and only the `secret.use` that
follows files the approval card, so otherwise the first card could never appear. An unknown
name, a login or local-program secret, a row that can't be read and a key with rules for 443
only add nothing and look the same. The reply speaks only of the names in the request. It
contains no name and no value. The call files no card, writes no audit row or diagnostic and
counts as no use.

Only `reserved:aft` is served; every other caller gets the uniform `not_found` before its
params are read. A stamp that `secret.use` refuses with reason `no_fonso` gets that refusal
here. More than 64 names, an invalid name or an unknown member is `invalid_params`.

On a computer whose secrets live elsewhere the call is forwarded to the home as
`federation.secret_targets` with the same params, after the checks of
`federation.secret_use` for the pairing and the member grant. Its reply crosses in the
clear, like an approval statement. If the home can't be reached, the answer is the
transient refusal of a forwarded `secret.use`. A home that answers `not_found` is too old to
store a port or doesn't let this computer use its secrets; the answer is then an empty
list, so that commands with ordinary keys go on and `secret.use` gives the reason.

### Flow secrets: install approval, run-time use and revocation

A flow grant lets one **installed flow version** use a secret while basal runs it, so a
scheduled flow reads its own API key instead of waking a Fonso. The holder is the identity
basal's stamp carries — `flow_id`, `flow_version`, `flow_code_hash` and `flow_install_id` —
not an asking scope. All four arrive together and only with `flow_id`. `flow_code_hash` is
core's stored hash: 64 lowercase hex, compared byte for byte and never recomputed here.

Basal is the only caller of `secret.request_flow_approval`, `secret.revoke_flow_grants`,
`secret.flow_install_status` and a flow-run `secret.use`; every other caller gets the uniform `not_found` before its params
are read. Basal's `secret.use` is flow-only: a stamp without the flow attributes is that
uniform `not_found` too, never an asking scope, so basal can never reach a Fonso grant.
The reverse holds as well — a flow grant never satisfies `reserved:aft` or
`reserved:cerebellum`, whose `secret.use` keeps its closed key set and its
mode-specific `approval_required` reply.

#### The flow identity object

Install requests, flow statements and `secret.list` rows write the same identity as one
nested object, with the stamp's names shortened:

| Stamp attribute (`scope.attributes.flow_*`) | Nested key |
|---|---|
| `flow_id` | `flow_id` |
| `flow_version` | `version` |
| `flow_code_hash` | `code_hash` |
| `flow_install_id` | `install_id` |

`flow_id` is 1–256 printable ASCII bytes; `version` is an integer from 1 to 2^53 − 1;
`code_hash` is exactly 64 lowercase hex characters; `install_id` is 1–256 printable ASCII
bytes (core mints 1–64 of `[A-Za-z0-9_-]`).

**Methods** describe how an API key may be used. Each is 1–16 bytes of `[A-Z]`, compared
byte for byte against the method of the call being served. `methods` belongs to API keys
alone: it is required for an API-key `target` and forbidden for a login `target`, checked
against the caller's own `target` before any secret lookup, so the refusal for a missing or
malformed list never depends on whether the name exists. The list is non-empty, without
duplicates, and stored and signed sorted ascending, so `["POST","GET"]` is accepted and
stored as `["GET","POST"]`, while `[]`, `["GET","GET"]`, `["get"]` and `["A",…]` past
16 bytes are `invalid_params`. A flow-run `secret.use` names its single `method` the same
way, and only for an API key.

#### `secret.request_flow_approval`

Basal calls this once per secret an installed flow version needs, when the flow is
installed. Request `{name, flow, target, methods?}`: `name` has the usual grammar, `flow` is
the identity object above, `target` is an API key `{scheme, host, port?, path}` or a login
`{origin}`. A query is not allowed on an approval target. `methods` is required with an
API-shaped target and forbidden with a login target. There is no `coverage`, no `stamp` and
no Fonso name. An automation reaches services on port 443 only: a target without a port means
443 and never matches a rule with a port, no statement or signed row for an automation
contains a `port`, and an IP address stands in it only if the automation asked for exactly
that address. See [Ports and IP addresses](#ports-and-ip-addresses-in-api-key-rules).

An optional `client_features` lists what the caller can read: at most 16 distinct strings
of at most 64 bytes each (`null`, a repeat or an oversize list is `invalid_params`).
`flow-install-grants` says the caller can put signed grant rows on its install card.
A vault that accepts the member advertises `flow-install-grants/v1` in its manifest; an
older vault refuses any unknown member as `invalid_params`, so send `client_features`
only to a vault that advertises it. A vault still in forwarded mode checks the list and
otherwise ignores it.

<!-- golden:request_flow_approval.request.api_key -->
```json
{"name":"key","flow":{"flow_id":"daily-fetch","version":7,"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","install_id":"install-A"},"target":{"scheme":"https","host":"x.test","port":443,"path":"/repos/a/issues/1"},"methods":["GET"]}
```

The same ask for a site login, which has no `methods`:

<!-- golden:request_flow_approval.request.site_login -->
```json
{"name":"login","flow":{"flow_id":"daily-fetch","version":7,"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","install_id":"install-A"},"target":{"origin":"https://x.test"}}
```

Reply `{status: "approval_required", request_id, statement_b64url, expires_at_ms}`, the same
shape `secret.use` answers in the same case:

<!-- golden:request_flow_approval.result -->
```json
{"status":"approval_required","request_id":"01HF7YAT000000000000000001","statement_b64url":"eyJkdXJhdGlvbnMiOlsidmVyc2lvbiJdLCJmbG93Ijp7ImNvZGVfaGFzaCI6IjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYiLCJmbG93X2lkIjoiZGFpbHktZmV0Y2giLCJpbnN0YWxsX2lkIjoiaW5zdGFsbC1BIiwidmVyc2lvbiI6N30sIm1lbWJlcl9pZCI6ImZlZC1jb21wdXRlcjoyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiIsInJlcXVlc3RfZXhwaXJlc19hdF9tcyI6MTcwMDAwMDYwMDAwMCwicmVxdWVzdF9pZCI6IjAxSEY3WUFUMDAwMDAwMDAwMDAwMDAwMDAxIiwic2VjcmV0Ijp7ImluY2FybmF0aW9uIjoiMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAxNDkiLCJraW5kIjoiYWdlbnRfYXBpX2tleSIsIm5hbWUiOiJrZXkifSwidXNlIjp7Imhvc3QiOiJ4LnRlc3QiLCJsb2NhdGlvbiI6ImhlYWRlcjpYLUFwaS1LZXkiLCJtZXRob2RzIjpbIkdFVCJdLCJwYXRoX3ByZWZpeCI6Ii9yZXBvcy9hIn0sInYiOiJjay1zZWNyZXQtZmxvdy1zdGF0ZW1lbnQvdjEifQ","expires_at_ms":1700000600000}
```

**Ordered checks and refusals.** Checking stops at the first failure.

| Step | Condition | Answer |
|---|---|---|
| 1 | caller is not `reserved:basal` | uniform `not_found` |
| 2 | name, flow identity or target grammar invalid; `methods` missing, forbidden or malformed; unknown or missing key | `invalid_params` Error frame |
| 2 | a name over its limit | `limit_exceeded` (`context_overflow`) |
| 3 | unknown name, `corrupt` record, sealed-scope mismatch, or target mismatch | uniform `not_found` |
| 4 | an identical (incarnation, flow identity, methods) request is still live | the same request id and bytes |
| 4 | 16 live flow requests for this `flow_install_id`, or 256 flow requests in total, counted separately from Fonso requests. A Sign-ins & keys request that can't be approved any more doesn't count (see [the states](#secretflow_install_status)) | `pending_limit` (`transient`) |
| 4 | this vault's member id is unset | `secret_setup_incomplete` (`permanent`) |
| 4 | otherwise | `approval_required` with a new request |
| any | a store failure | `store_error` (`transient`); no request is created |

The request expiry is a 24-hour pending lifetime for flow requests. Approval grants a duration
`version` grant, which has no expiry of its own; the two are unrelated.

#### Flow approval for a Sign-ins & keys entry

Basal can also send `secret.request_flow_approval` with `provider` (a catalog key)
or `credential` (an exact credential id), in addition to `name`, `flow`, `target`
and `methods`. `connect_ref` is optional with `provider` only; it is 1–128 bytes
of `A-Za-z0-9._:-`. A by-provider request whose `connect_ref` is already bound
uses the bound entry if it is active, flow-usable and its key has not been
replaced. This form is served by the local vault even if its Fonso secrets live
on another member. A forwarded request may not carry any of these three new fields.

The selector form does not look up a Fonso secret. Its checks are ordered:

| Step | Check | Refusal or outcome |
|---|---|---|
| 1 | Caller is not `reserved:basal` | uniform `not_found` |
| 2 | Grammar, including at most one selector, `connect_ref` only with `provider`, a required list of 1–5 distinct methods, and an HTTP target with no `query` or trailing slash except `/` | transport `invalid_params`, or `limit_exceeded` (`context_overflow`) for an existing size limit |
| 3 | Resolve the provider key in the API-key or token-key catalog, or resolve the exact id to a local, active entry of one of those kinds with a usable catalog descriptor | `unknown_provider`, `provider_not_flow_usable` (provider row has no usable descriptor), or `needs_connect` (the id does not resolve to a usable entry) |
| 4 | Target is HTTPS on port 443, on a receiving host of the catalog row | `host_not_allowed`. A token key also requires `GET`, `POST`, `PUT`, `PATCH` or `DELETE` and each `METHOD path` at most 512 bytes, else transport `invalid_params` |
| 5 | For `provider`, use a live binding to an active, flow-usable entry first; treat a dead binding as absent and otherwise choose among local, active, flow-usable entries | A usable bound entry or a usable exact `credential` makes a `cred` request. When choosing among entries: multiple entries give `entry_choice_required`, with `candidates` sorted by id, each `{id,label}` (label is null for the default id); no entry and no `connect_ref` gives `needs_connect`, with `provider`; no entry with `connect_ref` makes a `connect` request; exactly one entry makes a `cred` request |
| 6 | Check the current live grant and any unconsumed, unexpired pending entry requests for this flow identity and provider, without blocking reuse of an identical request | `grant_conflict` for a different name, a different pinned id or incarnation, or a switch between a pinned entry and an unbound `connect`. Two unbound `connect`s conflict if their `connect_ref`s differ. A replaced pin does not block the request, nor does a grant or request that a fleet vault reports `ended` because it has no connection reference. A `cred` may follow a same-named unbound `connect` |
| 7 | Reuse an identical live request if its credential pin and signed catalog scope still match | The same request id and statement bytes |
| 8 | Check setup and capacity as for the name form, counting both kinds of flow requests toward the same limits | `secret_setup_incomplete` or `pending_limit` (`transient`) |
| 9 | Otherwise | `approval_required` with a new request, expiring in 24 hours |

The new refusal codes above are `permanent` Result errors, with `provider` and
`candidates` inside `error` where present. Store failures remain `store_error`
(`transient`). Reuse includes the full flow identity, name, selector, host, path
prefix and sorted methods. For `cred`, the selector includes the id and
incarnation, and the request also pins the material fingerprint privately. If the
request came with a `connect_ref` that already has its key, that reference is part of
the selector too: the vault keeps it with the request, and the statement doesn't show
it. A `connect` selector includes the provider and connection reference. Changes to a
signed catalog location require a fresh request.
See the [pending-request conflict sample](../crates/credentials-module/tests/fixtures/connect-flow-v1.3/README.md).

A `cred` statement signs the exact `credential` object `{id,incarnation,name}`;
a `connect` statement signs `{connect_ref,name,provider}` in `connect` instead.
Both are canonical JSON, with `durations:["version"]` and
`use:{host,location,methods,path_prefix}` for the single requested host. The
fingerprint is not signed. An approved `cred` for a connection leaves the grant with
its connection reference, so the automation keeps its connected key when it is approved
again or gets a new version. The approval envelope must name the request id and
hash of those exact bytes. All four tags below are reserved as flow ids only on
selector-form requests. At run time, `secret.use` can select an entry grant by
its pinned credential id, whether the approval request used `provider` or `credential`.
A paired phone or desktop can include both statement types and ordinary flow secret
statements in one signed `secret.approve` envelope where the vault supports those
items. A vault that has not switched can refuse an item without stopping approval
of other valid items. A fleet vault applies all items in an envelope or none.

A vault that has not switched writes `ck-secret-flow-connect-statement/v1` and
`ck-secret-flow-credential-statement/v1`, with no `mode` member. A fleet vault
writes `ck-secret-flow-connect-statement/v2` for a new connection and
`ck-secret-flow-credential-statement/v2` when the `connect_ref` already has a
live binding. The v2 statements add `"mode":"fleet"` to the corresponding v1
members. A saved key requested without a live binding comes back as a signed
grant row on a fleet vault. An unanswered `cred` item that a fleet vault filed before
it kept the reference is refused with `approval_invalid`; the automation asks again.

A vault that has not switched verifies an envelope against the device's
registered approval key and refuses v2 items with `mode_changed`. A fleet vault
verifies v2 envelopes against the device's Connected Devices consent key from
the fleet key book. The local trusted Desktop can commit an unsigned v2 envelope
under the existing fleet confirmation rules. After the switch, pending v1
connection statements are superseded and refused with `mode_changed`; pending v1
credential statements keep their existing superseded refusal. See the
[connection flow samples](../crates/credentials-module/tests/fixtures/connect-flow-v2.1/README.md).

On a trusted desktop with confirmation enabled, a single local entry envelope
can be approved even when Fonso secrets live on another member. Approval checks
the pin and conflicts again in the write transaction. It refuses
`credential_replaced` (permanent) if the pinned material changed or disappeared,
and `provider_not_flow_usable` (permanent) if the signed host or location no
longer matches the catalog. A `connect` statement does not name a particular key:
approval pins the grant to the live binding at approval time, or leaves the grant
unpinned if the binding is dead or absent. An identical-byte overwrite does not replace a pin;
this does not apply to a token-key replacement that changes its incarnation.
Without a confirmed carry, a replacement marks existing pins replaced even if
the old bytes are later restored. Fonso secret approvals and entry approvals do
not replace or conflict with one another.

The paired-device route approves a flow card only when every statement's
`member_id` is the secrets home the card is sent to. It cannot approve a card
for a different member or one that mixes members. The local desktop entry
approval above is a separate route.

#### Keeping automations on a replaced key

For an in-place replacement that changes a key used by live pinned automations,
the vault asks `operator.confirm` on the replacing route. The summary gives the
number of installed automations using the key, whether their permission is an entry
grant or, on a fleet vault, a signed record. An automation with several counts once. If the operation already needs a
computer check, the same prompt covers both decisions; that operation's existing
confirmation requirements still apply.

On confirmation, the replacement, the `connect_ref` binding updates, the flow
grant updates, and one `flow_pins_carried` audit row commit together. Existing flow
grants and by-provider requests use the new key without changing the client or
renewing the grants. Outstanding approval requests for the old key do not carry.
Deleting a key and creating one at the same id never carries pins.

A signed record names the key by its id, not by its value, so it stays as the person signed
it. Beside the record the vault keeps a pin: the key's incarnation and a fingerprint of its
value, which every use compares with the current key. A carry moves only this pin, on this
computer.
A permission that is held, removed or already marked replaced isn't counted and isn't
carried.

If the check was only for the carry and is declined or unavailable, the vault
still replaces the key and marks the pins replaced. Offline CLI writes never carry
pins. If the pins change while the prompt is open, the vault does not carry them
on the strength of the earlier confirmation. These automations need fresh approval.

Successful replacement results (including `admin.op`, desktop `key.create`, and
the key-mode `login.watch` done event) may add exactly one of these members:

| Member | Meaning |
|---|---|
| `automations_kept: N` | N automations now use the new key after a confirmed carry. |
| `automations_waiting: N` | N automations lost their pin and wait for a fresh approval. |

Both members are absent when no live automation was affected. The CLI reports a
nonzero count in plain language. See the [replacement samples](../crates/credentials-module/tests/fixtures/connect-flow-v1.2/README.md)
and the [samples of the `done` event](../crates/credentials-module/tests/fixtures/key-replace-done-v1/README.md).

<a id="removing-a-key-ends-its-permissions"></a>**Permissions of a removed key.** Removing a key
under Sign-ins & keys, here or by sync, also ends this computer's fleet permissions for it in
the same transaction, as for a [deleted secret](#deleting-a-secret-ends-its-permissions).
That includes permissions that a replacement had marked before. A replaced key's permission
stays accepted and listed until the automation gets a new one or a person removes it.

#### `secret.use` from a flow run

Basal's `secret.use` accepts `{name, stamp, target, method?}` for a Fonso secret,
`{provider, stamp, target, method}` for a catalog provider, or
`{credential, stamp, target, method}` for an exact credential id. The vault advertises
`secret-use-credential/v1` in its manifest to declare support for the exact id. After
admission, an object with no selector (including `{}`) or more than one of `name`,
`provider` and `credential` returns a permanent `invalid_request` result before other
parameters are parsed. An explicit `coverage` or `connect_ref` is `invalid_params`.
Both entry selectors require an HTTP target and a method. For `name`, a method is required
for an HTTP target and forbidden for a site-login target. Basal relays the flow-run
`ScopeStamp` unchanged from the Subconscious runtime. The four `flow_*` attributes come
from `stamp.attributes`, not from the vault's own route binding. A request whose stamp
carries no `flow_id`, or whose four attributes are not all present, returns the uniform
`not_found` and records the `flow_identity` refusal detail.

<!-- golden:use.request.flow.api_key -->
```json
{"name":"key","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A","flow_code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","flow_install_id":"install-A","flow_version":7},"owner_authorized":true},"target":{"scheme":"https","host":"x.test","port":443,"path":"/repos/a/issues/1"},"method":"GET"}
```

A flow run serving a site login, which carries no `method`:

<!-- golden:use.request.flow.site_login -->
```json
{"name":"login","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A","flow_code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","flow_install_id":"install-A","flow_version":7},"owner_authorized":true},"target":{"origin":"https://x.test"}}
```

The `name` form releases only when a live flow grant for the secret's current incarnation
matches all four attributes exactly, the target passes the usual scope check, and, for an
API key, the `method` is in the grant's `methods`. The reply is the same three success shapes
as a Fonso call. A refusal never has a `reason`: `not_found` covers an unknown secret, a wrong
kind, no grant, a wrong target and an undeclared method alike. A flow run never creates a
pending request and never gets `approval_required`; only `secret.request_flow_approval` does.

Both entry forms run on the calling vault, regardless of its secret home. A forwarded
entry call is `not_found`. After the grammar and stamp checks above, the local vault
checks entry calls in this order:

| Step | Check | Refusal or outcome |
|---|---|---|
| 1 | Find the grant matching all four stamped flow attributes and the selector. On a fleet vault, a local grant counts only if it belongs to a connection; one without a connection reference, which older vaults could leave behind, needs a new approval. `provider` matches the grant's catalog key; `credential` matches only its exact pinned id, not its provider or name. | `not_found` if no grant matches |
| 2 | Require the signed host, HTTPS on port 443, a signed method and a path equal to the signed prefix or starting with that prefix followed by `/`. Prefix `/` matches every valid path. | `not_found` on mismatch |
| 3 | Resolve the provider stored in the grant. It must still be listed, allow the signed host, and match the signed `location` and the pinned entry's catalog provider, if pinned. | `provider_not_flow_usable` (permanent) |
| 4 | Check that the grant is bound and the credential pin still matches. | `needs_connect` for an unbound grant (only reachable by `provider`); `credential_replaced` for a stale pin (both permanent) |
| 5 | Check that the unreplaced entry is active. | `credential_unavailable` (transient) if inactive; otherwise release as below |

All three forms accept `target.query` on HTTP targets with the grammar above. Matching still
uses the host, port, path and method, never the query. The query is not stored with the grant
or written to the audit log. A static API-key release ignores it, and a named call removes
it when forwarded. A token-key release narrows the JWT to
one scope entry, `METHOD path` without a query or `METHOD path?query` when present, preserving
the raw query byte for byte. The full entry, including the space and any `?query`, must be
at most 512 bytes; a longer entry is `scope_invalid` (permanent). Token reuse is keyed by
the full scope, so a different query does not reuse that token. The mint limit is
`rate_limited` (transient). The normal `agent_api_key` release carries the bare key or JWT in
`key_b64url`, with `location` determined by the approved provider descriptor. Each successful
release updates last use, and the first one audits `SecretFirstRelease` under the entry id.
See [the query release fixtures](../crates/credentials-module/tests/fixtures/connect-flow-v1/secret-use-query.json)
for a Fonso API-key release and a token-key release with its decoded JWT scope.
See [the exact credential release fixtures](../crates/credentials-module/tests/fixtures/secret-use-credential-v1/README.md)
for releases and refusals from the flow-run handler.

Before answering `grant_revocations_pending` (`transient`), the vault itself waits up to
2 seconds for delayed permission removals to be read. The caller may send the identical
request again after a pause. Nothing was used, recorded or shown to the person; every
other reply code keeps its meaning. No released vault sends this answer yet. See the
[recorded requests and replies](../crates/credentials-module/tests/fixtures/grant-revocations-pending-v1/README.md).

**Refusal details.** Each recorded refusal contributes to a local `auth_events` row whose `detail` is the variant
name only, never an identity value: `unknown_name`, `corrupt`, `sealed_scope`, `kind`,
`target`, and for flow calls `flow_identity` (the stamp is not a complete flow identity),
`flow_no_grant` (a complete identity with no matching grant) and `flow_method` (a grant
exists but does not declare this method).

#### `secret.revoke_flow_grants`

Request `{flow_install_id, flow_version?}`: the install to clear, and optionally one
version of it. Reply `{status: "revoked", grants}`, where `grants` is the number of grants
removed and may be 0; the call is idempotent. On a vault that serves its own secrets, one
transaction deletes the matching Fonso secret and entry grants and their pending requests,
so a request signed within its pending lifetime cannot recreate a revoked grant.

When the secret home is another member, the local vault commits removal of its entry grants
and requests first, then forwards the Fonso secret revocation. A successful reply sums the
local and home grant counts. If forwarding fails, the reply is the forwarded refusal and the
local deletion stays committed. A retry counts only grants it actually removes. Malformed
parameters delete nothing locally and are forwarded for the home to validate, as before.
A forwarded revocation never removes entry grants or requests on the home.

<!-- golden:revoke_flow_grants.request -->
```json
{"flow_install_id":"install-A","flow_version":7}
```

<!-- golden:revoke_flow_grants.result -->
```json
{"status":"revoked","grants":1}
```

Without `flow_version` every version of that install is cleared:

<!-- golden:revoke_flow_grants.request.all_versions -->
```json
{"flow_install_id":"install-A"}
```

<!-- golden:revoke_flow_grants.result.none -->
```json
{"status":"revoked","grants":0}
```

Basal revokes on uninstall, and a version's grants once a newer version replaced it and its
last run finished. Deleting a secret also deletes its flow grants, ends its [fleet
permissions](#deleting-a-secret-ends-its-permissions) and deletes its pending flow requests. The vault never expires an older version's grants when a newer one is granted, so
a still-running old version is not cut off; only an explicit revoke or a delete removes a
grant.

#### `secret.flow_install_status`

A vault advertising `secret-flow-install-status/v1` serves this query on the local vault
only. It is never forwarded or federated. Only `reserved:basal` can call it; other callers
get uniform `not_found` before parameter validation. The read takes one snapshot and does
not write state or audit rows.

The request has exactly these three required fields, with the same grammar as the
corresponding flow identity fields. Any other shape or value is `invalid_params`:

```json
{"flow_install_id":"install-A","flow_version":7,"flow_code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
```

The result is `{"items":[…]}`, one item per distinct `(kind, name)` the vault still holds
for that exact install id, version and code hash. An unknown identity returns `{"items":[]}`.
Each item has `kind`, `name` and `state`. A fleet flow-secret or saved-key record has
`kind: "grant"` and `record_id`; an entry has `kind: "connect"` or `"credential"`, like the
statement that asks for it, and keeps that kind after the approval. It has `request_id` if the
row deciding its state carries that id. A granted entry has no request id, so the member is
omitted. An item can also carry `bound: true`, only for `kind: "connect"`.
The vault omits `bound` rather than returning `false`. Items sort by kind, then id (no id first),
then name. If more than 64 distinct pairs match, the vault returns `limit_exceeded`
(`context_overflow`), not a truncated list.

Each pair gets the first applicable state:

- `granted`: a current fleet record was accepted by the fleet guard, or an entry grant can
  use its key now (see below). A revoked or superseded fleet record does not count as a
  current grant. A saved-key record doesn't either once its key was replaced without
  [keeping the automations](#keeping-automations-on-a-replaced-key), or removed.
- `pending`: not granted, but an active, uncancelled prepared record is still within
  its delivery window (`now <= deliver_until_ms`) or has arrived in time and
  [waits for its check](#when-a-delivery-is-in-time), or an entry request is unconsumed,
  unexpired (`now < request_expires_at_ms`) and can still be approved, or an entry grant is
  pending (see below).
  A refused fleet signature does not end an otherwise deliverable preparation: a valid
  answer can still arrive.
- `ended`: rows remain, but none is granted or pending, for example after expiry, cancellation,
  revocation, or consumption without a grant. Older rows do not override a better state.
  A saved-key record is `ended` when its key was removed, and when its key was replaced and
  the automation needs a new approval. Asking again makes the item `pending`.

For an entry grant the vault makes the checks of `secret.use`, so a grant that
`secret.use` refuses for good is never `granted`. It checks the grant's own pin, not the
current binding for the reference. A `connect` item with a pin has `bound: true` in every
state:

- No pin: `pending`, with no `bound` member. Only a `connect` item can have none.
- The pin still names the current key and the key can serve: `granted`.
- The pin still names the current key but the key cannot currently serve,
  for example if it needs re-sign-in: `pending`.
- The key was removed, the grant is marked replaced, or the pin no longer
  matches the current key: `ended`. Reusing the reference does not revive that grant or let it release the new key.
- On a fleet vault, a `credential` grant or request without a connection reference, from
  before the vault kept it: `ended`. The automation has to ask again.

A `credential` request names one exact key. If that key is replaced or removed before the
approval, the vault refuses the approval with `credential_replaced`, so the request is
`ended` at once and the automation has to ask again. Such a request no longer blocks a signed
grant for the same name or provider.

Only a `connect` item that is `pending` without `bound` can take a new key; add it on this
vault with the same `provider` and `connect_ref` (phone `key.deposit` with `connect_ref`, or
the local Desktop's key session).

After Approve, Automations polls the local vault and matches the reply against the complete
set of `(kind, name)` pairs it filed for the card. An expected pair missing from a reply
counts as `ended`: housekeeping may already have removed the request. Turn on the flow only
when every expected pair is `granted`. For a pending connection, wait for a new key to bind
or for the bound key to become usable, according to `bound`. On any expected `ended`, or if
the card's deadline passes with an expected pair still `pending`, treat the install as declined and call
`secret.revoke_flow_grants`. The vault never hears a device's decline of a v2 entry; the card's
own decline is still the signal to treat the install as declined.

See the pinned [flow install status samples](../crates/credentials-module/tests/fixtures/flow-install-status-v1/README.md).

#### Listing a flow grant

`secret.list` shows a flow grant under a new per-secret array, `flow_grants`, whose
`{grant_id, flow, duration, methods?, last_use_ms?}` names the flow identity object in place
of an asking scope, has no `coverage` and no `expires_at_ms`, and carries `methods` only for
an API key. `ck auth secret list` and `ck auth secret grants` print the holder as
`flow:<flow_id>@<version>/<install_id>`, with duration `version` and
`methods=<A,B>` where the secret has methods, and `expiry=none`.

`permissions.list` lists each flow grant as one row, in the flow holder that Cingulate's
`permissions/v1` contract defines from tag `permissions-v1.1` (cingulate `49fab2ea`; the
vendored provider vectors `grt_06` and `grt_07` pin the shape). The holder is
`{kind: "flow", flow_id, flow_version, flow_install_id}`. The row carries `methods`, a
non-empty list of uppercase HTTP methods, only for an API-key grant, and carries neither
`agent_id` nor `expires_at_ms`. Flow rows appear only in an unfiltered read: a row that
names no Fonso can never answer `permissions.list {agent_id}`.

#### The flow statement

The flow statement is `ck-secret-flow-statement/v1`: the `ck-secret-use-statement/v1`
fields except that `flow` replaces `scope` and `agent_id`, there is no `coverage`,
`durations` is exactly `["version"]`, and an API key's `use` gains `methods`. `use` is built
from the secret's stored scope as for a Fonso, so approval binds the stored host and path
prefix (or origin), and any run-time target that passes the scope check is covered. This
statement is the pinned flow vector `flow-version` of
`crates/credentials-core/tests/vectors/secret-flow-approval-v1.json`, decoded:

<!-- golden:statement.flow -->
```json
{"durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-statement/v1"}
```

A login's flow statement carries `use: {origin}` and no `methods`.

#### The `version` duration

A flow approval is an `allow` envelope whose `duration` is `version` and whose
`grant_expires_at_ms` is 0. `version` is valid only on an `allow` envelope with that 0, and
every other duration value keeps the meaning it has for Fonsos. The envelope keeps its shape
and its single `grant_expires_at_ms` for the whole batch; `ApprovalItem` stays
`{request_id, statement_sha256}` and an item carrying any other key, `duration` included, is
the whole-envelope `approval_invalid`.

<!-- golden:envelope.flow -->
```json
{"decision":"allow","device_fingerprint":"11111111111111111111111111111111","duration":"version","grant_expires_at_ms":0,"issued_at_ms":1700000000000,"items":[{"request_id":"01HF7YAT000000000000000001","statement_sha256":"bcf3f59a99c0beaa52366c6fa37af6a799460257215252d804ce7474240a7c57"},{"request_id":"01HF7YAT000000000000000002","statement_sha256":"1a912e7090daa30f10111228ae3ef4275fd6faaae754f2aec9c3f6cbc90bb6b8"}],"v":"ck-secret-use-envelope/v1"}
```

<!-- golden:envelope.flow.bytes -->
```json
"eyJkZWNpc2lvbiI6ImFsbG93IiwiZGV2aWNlX2ZpbmdlcnByaW50IjoiMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJkdXJhdGlvbiI6InZlcnNpb24iLCJncmFudF9leHBpcmVzX2F0X21zIjowLCJpc3N1ZWRfYXRfbXMiOjE3MDAwMDAwMDAwMDAsIml0ZW1zIjpbeyJyZXF1ZXN0X2lkIjoiMDFIRjdZQVQwMDAwMDAwMDAwMDAwMDAwMDEiLCJzdGF0ZW1lbnRfc2hhMjU2IjoiYmNmM2Y1OWE5OWMwYmVhYTUyMzY2YzZmYTM3YWY2YTc5OTQ2MDI1NzIxNTI1MmQ4MDRjZTc0NzQyNDBhN2M1NyJ9LHsicmVxdWVzdF9pZCI6IjAxSEY3WUFUMDAwMDAwMDAwMDAwMDAwMDAyIiwic3RhdGVtZW50X3NoYTI1NiI6IjFhOTEyZTcwOTBkYWEzMGYxMDExMTIyOGFlM2VmNDI3NWZkNmZhYWFlNzU0ZjJhZWM5YzNmNmNiYzkwYmI2YjgifV0sInYiOiJjay1zZWNyZXQtdXNlLWVudmVsb3BlL3YxIn0"
```

The offered duration is checked per item. In a `version` envelope a Fonso item is refused
`approval_invalid` and a flow item is granted; in a `once`, `hour`, `session` or `permanent`
envelope a flow item is refused and the batch's other items proceed. The envelope's own
`approval_invalid` results never say which item failed a check.

#### `flow-identity-scopes/v1`

The vault's manifest provides `permissions/v1` and `flow-identity-scopes/v1`. subc-protocol
0.33.2 stamps `flow_version`, `flow_code_hash` and `flow_install_id` on a `ScopeStamp` only
for a reader that declares `flow-identity-scopes/v1`, so a vault without it would see
`flow_id` alone and could not hold a flow to one installed version. The vault needs the
fields themselves, not flow-scoped authority: it reads them from the sender's params and
still refuses a flow-scoped transport route bind. The capability therefore widens what the
stamp carries to this reader and changes nothing about who may use what.

### Forwarded secrets: the member relays the home's answer

Senders do not change. AFT, Cerebellum and basal keep calling their local vault's
`secret.use`, `secret.request_flow_approval` and `secret.revoke_flow_grants` with the same
request and reply shapes. On a remote-role vault the local vault looks nothing up locally:
it forwards the call to the home over the federation channel and relays the home's answer,
mapped to the same §15 reply and refusal shapes. A request from another computer with the
same stamp gets its own v2 approval request, never the other computer's grant: the holder
is the asking computer, and pending reuse never merges requests from different askers. Only
a forwarded flow approval also refuses a flow id equal to a v2 tag; the local check stays
v1-only, so single-computer behaviour is unchanged.

The asking vault's retry deadline is shorter than the home's 10-minute receipt lifetime.
A forwarded call that authoritatively fails (unknown secret, wrong target or flow identity,
unpaired member, missing or stale `secret_use` grant, changed incarnation, gone or expired
grant) is the uniform `not_found`, without the `reason` a vault gives for its own secrets.
A check that cannot be performed keeps its transient
code and decides nothing: a callosum timeout or `fed_not_ready` at the home answers
`home_unavailable`, and a home store failure keeps its mapped transient code; neither
writes a refusal audit. The
member maps the home's answer to its consumer as:

| Home answer | Member's `secret.use` code / class | Stored effect |
|---|---|---|
| `approval_required`, `released` (opened) | relayed (§15 shapes) | diagnostics only |
| §15 refusal code | same code, this vault's own class | outcome only |
| `home_unavailable`, or a code this vault does not know | `home_unavailable` / transient | outcome only |
| unreachable, deadline, partition, retry-safe or outcome-unknown callosum failure | `home_unreachable` / transient | outcome only |
| this vault's own self id or transfer key absent | `transfer_key_missing` / permanent, `remedy_member` = this vault when its self id is known | outcome only |
| no announced key for the home, or an unusable role setting | `remote_setup_incomplete` / permanent, `remedy_member` = who must fix it | outcome only |
| permanent callosum class | `federation_setup_invalid` / permanent | outcome only |
| the sealed reply will not open (aad, key or info mismatch) | `remote_seal_invalid` / permanent | outcome only |
| the opened reply fails validation | `remote_reply_invalid` / permanent | outcome only |

Only grants made for the asking computer release, and a release crosses back only sealed.
The asking vault records each forwarded call and its outcome code (never material); the
home records requests, grants and releases as locally, plus `asking_member_id`. A grant
revocation, timed-grant expiry, `secret.revoke_flow_grants` or secret delete ends replay at
once: a same-nonce retry is `not_found`.

#### Forwarded statements are v2

Local statements stay `ck-secret-use-statement/v1` and `ck-secret-flow-statement/v1`, byte
for byte. A forwarded request produces `ck-secret-use-statement/v2` and
`ck-secret-flow-statement/v2`: the v1 object plus one required key,
`"asking_member_id":"fed-computer:…"`, RFC 8785 canonical as today. Approval checks the
statement's `asking_member_id` equals the pending row's, and that the version is v2 exactly
when the row's value is non-empty. The grant inherits the pending row's value. Delete
statements are unchanged. The v2 tags are registered in `docs/domain-separators.txt`. Phone
and Cingulate strict decoders reject v2 until they add it: only after the operator sets
`secrets.home_member` is a v2 statement ever produced, because nothing forwards while the
setting is unset.

The v2 examples are the pinned flow vectors' forwarded cases
(`crates/credentials-core/tests/vectors/secret-approval-v2.json` and
`secret-flow-approval-v2.json`), decoded:

<!-- golden:statement.use.v2 -->
```json
{"agent_id":"agent-A","asking_member_id":"fed-computer:11111111111111111111111111111111","coverage":"scope","durations":["once","hour","session","permanent"],"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","path_prefix":"/repos/a"},"v":"ck-secret-use-statement/v2"}
```

<!-- golden:statement.flow.v2 -->
```json
{"asking_member_id":"fed-computer:11111111111111111111111111111111","durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-statement/v2"}
```

A login's v2 statement carries `use: {origin}` and no `methods`, as its v1 does.
`secret_contract_tests.rs` (`forwarded_statements_are_v2_and_match_the_pinned_vectors`)
pins the v2 key sets (each v1 set plus `asking_member_id`), checks the golden text equals
the real encoders' pinned vectors byte for byte, and checks a forwarded approval from the
real store carries the v2 tag naming the asker while the local one stays v1.

### Signed statement and envelope

The approval statement, the delete statement and the envelope are RFC 8785 (JCS)
canonical JSON, carried as unpadded base64url. All integers are JSON numbers no larger
than 2^53 − 1; there are no floats; strings are UTF-8. Their `v` field is their domain
tag, registered in `docs/domain-separators.txt`. The examples below are the pinned phone-app
test vectors (`crates/credentials-core/tests/vectors/secret-approval-v1.json`), decoded.

Approval statement, exactly `{v, request_id, member_id, scope: {owner, kind, ref, epoch},
agent_id, coverage, secret: {name, kind, incarnation}, use, durations,
request_expires_at_ms}`:

* `scope` is the mapped asking scope; `owner` is rendered as in the stamp grammar.
* `agent_id` is `attributes.agent_id` for a `head` stamp. For a `worker` stamp it is
  only `attributes.on_behalf_of_agent`, or `null` when absent; `attributes.agent_id`
  is ignored, with no parent or other identity fallback. Ephemeral and other scopes
  keep the existing `attributes.agent_id`-or-`null` behavior. This is display
  attribution, not authority: the grant stays bound to the mapped asking scope.
  The approval card supplies the human name. Worker v1, forwarded v2, multi-host v3,
  unnamed-worker and grant-listing samples are pinned in
  `crates/credentials-core/tests/vectors/secret-worker-agent-v1.json`.
* `use` is taken from the record's sealed scope: `{host, path_prefix, port?, location}` for
  an API key (`path_prefix` is `""` for every path, `port` is absent for 443) or `{origin}`
  for a login. It never carries the requested path.
* `durations` is the offered list in the order once, hour, session, permanent; an
  `agent_and_workers` statement offers only `permanent`. A vault that declares
  `secret-workers-choice/v1` no longer writes one.

<!-- golden:statement.use -->
```json
{"agent_id":"agent-A","coverage":"scope","durations":["once","hour","session","permanent"],"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","path_prefix":"/repos/a"},"v":"ck-secret-use-statement/v1"}
```

V1 delete statement, exactly `{v, request_id, member_id, secret: {name, kind, incarnation},
request_expires_at_ms}`:

<!-- golden:statement.delete -->
```json
{"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"v":"ck-secret-delete-statement/v1"}
```

See [`secret.delete`](#secretdelete) for v2 (a synced secret in `secrets`) and
[v3](#deleting-a-password-saved-on-another-computer) (a password in `programs_elsewhere`).

Envelope, exactly `{v, items: [{request_id, statement_sha256}], decision, duration,
grant_expires_at_ms, device_fingerprint, issued_at_ms}`. `statement_sha256` is the lowercase
hex SHA-256 of the decoded statement bytes. `decision` is `allow` (durations `once`,
`hour`, `session`, `permanent`) or `delete` (duration `none`). The required
`grant_expires_at_ms` is `issued_at_ms` + 600,000 for `once`, + 3,600,000 for `hour`,
+ 86,400,000 for `session`, 0 for `permanent`, and the delete request's expiry for `none`.
The duration tokens are signed and never change. Every surface shows them in the same
plain words: `once` is "Once", `hour` is "For an hour", `session` is "For a day" and
`permanent` is "Until you revoke it". Inside a sentence they are lowercase, as in the
vault's computer-check sentence ("… to use the secret ‹name› for a day.").
In fleet mode the statement is `ck-secret-use-statement/v4`. For a login it can have the member
`"sign_in": true`, which is part of the signed digest and otherwise absent: see
[signing in with a saved login](#signing-in-with-a-saved-login).
An envelope carries at most `MAX_ENVELOPE_ITEMS` = 16 items. A v3 delete must
be the only item in its envelope. Approval and delete
commits use the [paired approval signature](#secretphone_keys_register) over the
decoded envelope bytes, by the approval key registered for the fingerprint under
its current pairing. An approval that shares its signature with other parts of a card is
signed [as a list](#one-signature-for-a-whole-card) instead. The vault parses the envelope strictly:
unknown or duplicate keys, and bytes that differ from the canonical re-encoding of the
parse, are `approval_invalid`. The SHA-256 of the exact accepted envelope bytes is stored
on every grant it creates and is the `payload_hash` of its audit rows.

<!-- golden:envelope.allow -->
```json
{"decision":"allow","device_fingerprint":"11111111111111111111111111111111","duration":"hour","grant_expires_at_ms":1700003600000,"issued_at_ms":1700000000000,"items":[{"request_id":"01HF7YAT000000000000000001","statement_sha256":"de3174feb14cf2e29ec73080df785ee615749d638cc81bed9aae48079d0cb81b"}],"v":"ck-secret-use-envelope/v1"}
```

<!-- golden:envelope.delete -->
```json
{"decision":"delete","device_fingerprint":"11111111111111111111111111111111","duration":"none","grant_expires_at_ms":1700000600000,"issued_at_ms":1700000000000,"items":[{"request_id":"01HF7YAT000000000000000001","statement_sha256":"df65ad8cd63b5ebee80d587d305c8e1961121a3671f1d6658424252ae7bfa5f2"}],"v":"ck-secret-use-envelope/v1"}
```

Per item, after the whole-envelope checks: the request must be live (unconsumed and
before its expiry) and of the envelope's kind (approval or delete); `statement_sha256`
must equal its stored statement digest; the time of the request −
120,000 ≤ `issued_at_ms` < `request_expires_at_ms`, where the time of the request is the one
in the first ten characters of `request_id`, or for a flow request its end − 86,400,000, and the
120,000 ms allow for a device whose clock is behind the vault's;
|vault now − `issued_at_ms`| ≤ 120,000 (an [exact resend](#secretapprove) of an accepted
envelope is answered before these checks). A device whose own clock may be wrong can take
`issued_at_ms` from the clock of the computer whose vault checks it: Approvals' `servedAtMs`
(feature `served-time`) plus the time since that reply arrived, measured on the device. It
does this only when that vault runs on the computer that served the time, and for
[vault access](#accessapprove) envelopes the same way. Times inside a record that the vault
prepared stay as they are. The statement's `member_id` must equal the current
self member id; the duration must be offered and `grant_expires_at_ms` exact. A live
record must have the statement's incarnation, except that a v3 delete checks its
pinned address and reviewed versions instead. For approval the statement's
`secret.kind` and `use` must equal the record's sealed scope. A pending request
the envelope does not list stays pending.

### Binary byte layouts

Every binary field below is prefixed by its u64 little-endian byte length. Text is UTF-8
without normalization; absent optional fields are zero length. In order:

* AAD: `ck-secret-deposit-aad/v1`, deposit_id, member_id, name, kind, then host,
  path_prefix-or-empty, location (API key), or origin (login).
* Plaintext: `ck-secret-deposit-plaintext/v1`, then key bytes, or username, password,
  otpauth URI-or-empty.
* Sealed body: `ck-secret-sealed-body/v1`, kind, scope fields as above, plaintext fields.
* Deposit digest: SHA-256 over framed deposit_id, enc, ciphertext, rebuilt AAD, no tag.

The shared deposit/operator material validator refuses malformed framing/UTF-8/otpauth
without echoing content. Username ≤256 bytes, password ≤1,024, API key ≤8,192. TOTP accepts
SHA1/SHA256/SHA512, digits 6 or 8, period 15–120 inclusive (default 30); HOTP is refused.
Header names are RFC 9110 tokens ≤64 bytes. `Host`, `Cookie`, `Content-Length` and
`Authorization` are refused in every ASCII case; `header:X-Api-Key` is accepted.

### Secret codes

Every refusal the secret operations can give. Result errors are a `Response` frame whose
body is `{"result":{"error":{"code":"…","class":"…"}}}`, for example:

<!-- golden:error.result -->
```json
{"error":{"code":"approval_invalid","class":"permanent"}}
```

<!-- golden:error.phone_not_attested -->
```json
{"error":{"code":"phone_not_attested","class":"permanent"}}
```

Transport errors are an `Error` frame `{"code":"…","message":"…"}` with no class (§1a);
the message is fixed text and never echoes the request.

| Code | Class | Form | Meaning |
|---|---|---|---|
| `invalid_params` | none | transport Error | request grammar or key set, stamp shape, coverage not permitted, malformed `card_ref`, bearer params on a phone channel |
| `not_found` | `permanent` | result error | uniform refusal: not a sender or phone channel, unknown or unusable name, unmapped scope, target mismatch, wrong member id or unopenable deposit; a delete whose v2 set is no longer current. `secret.use` for a Fonso scope may add [`reason`](#secretuse-the-sender-contract) for AFT and Cerebellum |
| `statement_outdated` | `permanent` | result error | an admitted delete commit carries a v1 statement, which has no reviewed set, for a name that exists and is synced; nothing changed; the message is fixed text |
| `sync_update_needed` | `permanent` | result error | A delete statement request or commit for a synced name or address with data that a vault update would make readable. Nothing changed; the message is fixed text. |
| `sync_conflict_unresolved` | `permanent` | result error | A local-name delete statement request whose live versions hold different values; or a local-name delete commit whose reviewed set matches but includes different values. Resolve before deleting. V3 names every version and keeps none. |
| `ambiguous` | `permanent` | result error | more than one active Basic sign-in secret covers a name-less web-request target |
| `limit_exceeded` | `context_overflow` | result error | a length or size over its limit |
| `approval_invalid` | `permanent` | result error, or the `code` of a refused `results` item | an envelope or item failed a check; never says which |
| `phone_not_registered` | `permanent` | result error | the device is absent from Callosum, or has no keys under its current pairing |
| `phone_not_attested` | `permanent` | result error | a key registration, secret approval/delete or manifest approval arrived without the route's production build mark, or a phone whose pairing row reports no accepted proof of the genuine app tried to register new or different keys |
| `phone_key_conflict` | `permanent` | result error | different keys for an already registered (fingerprint, pairing) on a phone route, or while the row that decides the approval key still proves the stored one |
| `approval_key_unproven` | `permanent` | result error | a registration, signed approval or delete statement request from an app, or from a phone whose row says `attested_by: "android_key"`, has no matching Callosum proof for the current pairing's approval key |
| `deposit_conflict` | `permanent` | result error | a used deposit id with different bytes, a different member or operation, or an incarnation that no longer exists |
| `name_exists` | `permanent` | result error | a new deposit for a name that already has a record, corrupt included |
| `secret_key_unusable` | `permanent` | result error | a new service key cannot be used; includes `reason` and, for `too_short` only, `min_length` |
| `secret_setup_incomplete` | `permanent` | result error | this vault's member id is unset, or its deposit key is unusable |
| `secret_multi_host_disabled` | `permanent` | result error | creating an API key with multiple rules or a wildcard, or a login with multiple origins, while `secret.multi_host` is off or unreadable |
| `secret_port_unsupported` | `permanent` | result error | creating a secret whose rule names a port or an IP address, or a use or automation request that needs a card for one, while Approvals or Code Tools on this computer doesn't declare `secret-rule-port/v1`, or while this vault uses fleet permissions and can't sign such a rule in a permission record; nothing was stored |
| `secret_basic_auth_disabled` | `permanent` | result error | creating a Basic sign-in secret while `secret.basic_auth` is off or unreadable |
| `secret_local_programs_disabled` | `permanent` | result error or refused `secret.approve` item | creating or depositing a local-program secret, or approving a local-program item, while `secret.local_programs` is off or unreadable |
| `pairing_unavailable` | `transient` | result error | callosum did not answer the pairing lookup within the 1,500 ms budget |
| `expired` | `permanent` | result error | `access.approve`: the request expired |
| `already_decided` | `permanent` | result error | `access.approve`: the request was declined or a different envelope already decided it |
| `pending_limit` | `transient` | result error | too many open approval requests ([8 per mapped scope, 256 in total](#open-request-limits)), or in fleet mode the person declined this Fonso and secret less than 60 seconds ago (then with `reason: "declined"` for AFT and Cerebellum) |
| `grant_revocations_pending` | `transient` | result error | the vault is applying delayed removals after startup, account change or a recovery; nothing was released |
| `store_error` | `transient` | result error | store or audit failure, or the daemon could not collect the task result; do not infer rollback from this code |
| `permissions_operator_required` | none | transport Error | `permissions.list` or `permissions.revoke` from a caller other than `reserved:cingulate` or the MAC-authenticated operator; body per `permissions/v1` |

`secret_error_codes_are_golden_and_match_the_doc_table` pins each code's class and body
and checks this table in both directions.

### Phone transition audit

Payload hashes use SHA-256 of the ordered length-prefixed fields above, never plaintext
material or its digest. Vault-global rows have no target.

| Op | Actor | Target | Payload fields |
|---|---|---|---|
| `secret_phone_gate_set` | offline-cli, route-admin, or `vault` ([at start](#switch-defaults)) | none | enabled (`true`/`false`) |
| `secret_multi_host_set` | offline-cli, route-admin, or `vault` ([at start](#switch-defaults)) | none | enabled (`true`/`false`) |
| `secret_basic_auth_set` | offline-cli, route-admin, or `vault` ([at start](#switch-defaults)) | none | enabled (`true`/`false`) |
| `secret_local_programs_set` | offline-cli, route-admin, or `vault` ([at start](#switch-defaults)) | none | enabled (`true`/`false`) |
| `ssh_key_agent_allow` | offline-cli or route-admin | signing credential id | keyed fingerprint of the resulting enrollment JSON |
| `ssh_key_agent_deny` | offline-cli or route-admin | signing credential id | keyed fingerprint of JSON `null` |
| `secret_phone_register` | `fed-phone:<fp>` or `fed-app:<fp>` | secret-phone\|<fp> | pairing_id, raw deposit_pub, raw approval_pub |
| `secret_phone_replace` | `fed-app:<fp>` or `fed-phone:<fp>` | secret-phone\|<fp> | pairing_id, old raw approval_pub, new raw deposit_pub, new raw approval_pub |
| `secret_store` | fed-phone:<fp> | secret\|<name> | kind, incarnation, scope fields, deposit_id |
| `secret_grant_expire` | vault | secret\|<name> | grant_id, incarnation, expires_at_ms (u64 LE) |

### Multi-host secret scopes (normative extension)

This extension defines the contract for extended scopes. Until the creation setting is
enabled, readers must still understand these shapes but no new extended secret can be
created. A **legacy scope** is one exact API-key host with an optional prefix and one
location, or one login origin. An **extended scope** is two or more API-key rules, any
wildcard rule (including a lone wildcard), or two or more login origins. All legacy
encodings, published vectors, use requests and replies, delete statements, grant
durations and coverage remain byte-identical. Only extended scopes use the encodings
below. Earlier single-host examples describe legacy scopes, not the extended key sets.

#### Input, emitted and stored shapes

The kind strings remain `agent_api_key` and `site_login`. Scope fields in phone
`secret.deposit` and `admin.secret_put` have exactly one of these forms:

* Legacy API key: `{host, path_prefix?, location}`. A wildcard in `host` is
  `invalid_params`; legacy `--host` never accepts wildcards.
* Extended API key: `{rules: [{host, path_prefix?}, …], location}` with no top-level
  `host` or `path_prefix`. A one-entry array is valid only for a wildcard rule or a rule
  with a port.
* Legacy login: `{origin}`. Extended login: `{origins: [origin, …]}` with no `origin`.
  A one-entry `origins` array is always `invalid_params`.

A rule has exactly `host` and optional `path_prefix`, both strings, and optionally
`port` ([Ports and IP addresses](#ports-and-ip-addresses-in-api-key-rules)). Unknown keys,
non-string entries or field values, non-array or empty `rules`/`origins`, mixed legacy
and extended scope fields, and fields for the other kind are `invalid_params`.
Phone field presence is by key, even if its value is null, and its key sets are closed.
For `admin.secret_put` only, the legacy optional fields count as present when non-null:
unused legacy fields serialize as null. New optional `rules` and `origins` fields are
omitted when absent, so a legacy put has exactly its old serialization.

Canonical rules sort bytewise by `(host, path_prefix)`, with an absent prefix sorting
as `""`. Exact duplicate rules are refused. Overlapping distinct rules are accepted:
`*.x.y` with `a.x.y`, or one host with and without a prefix. Origins sort bytewise by
the strings **as sent**, which are stored unchanged. Equal `canonical_origin` results
are duplicates (`https://x.test` and `https://x.test:443`); these are refused.
Canonical order is the stored, listed, signed and approval-card reading order. Core
canonicalizes deposit and put scopes, including crafted admin operations; sorting is
not merely a CLI responsibility. A deposit may arrive in non-canonical order, but the
vault canonicalizes only after verifying the AAD over the sent order.

Every vault-emitted rule object (statement v3, `secret.list`, stored column) has both
`host` and `path_prefix`, with `""` for no prefix. Stored decode maps that empty string
to absent before applying grammar and limits. Explicit `path_prefix: ""` in input is
still `invalid_params`. Stored decode never consults the PSL.

#### Grammar, matching, limits and refusal order

The shared rule crate parses every scope at deposit, put and use, legacy included.
An exact host is nonempty lowercase ASCII DNS text: nonempty dot-separated labels,
each containing only `a`–`z`, digits and `-`, with no edge hyphen or trailing dot, and not
made only of numbers. An IP address follows its own rules ([Ports and IP addresses](#ports-and-ip-addresses-in-api-key-rules)). A-labels (`xn--…`) are accepted, U-labels refused. The legacy grammar does not
add a separate label-length cap. Host grammar is checked before its 253-byte cap.
A wildcard host is `*.` followed by that exact-host grammar and matches **exactly one**
additional leftmost label: `*.x.y` matches `a.x.y`, not `x.y` or `a.b.x.y`.
The 253-byte host cap includes `*.`. No other placement of `*` is valid: `*`, `*.`,
`a.*.b`, `*a.b` and `*.*.b` are refused. Login origins never accept wildcards.

Prefixes retain the legacy path grammar and 1,024-byte cap. A path starts with `/`,
contains no `//`, and uses only ASCII alphanumerics or `-._~!$&'()*+,;=:@/%`.
Each `%` must have two hex digits; the decoded byte must be printable ASCII
(`0x21`–`0x7e`) other than `/`, `.`, `%`, `\` or `;`. A segment before its first `;`
must not decode to `.` or `..`. A prefix cannot end in `/`, so `/`, `/repos/a/` and
`""` are refused. Grammar (including the trailing slash check) precedes the byte cap.
The `*` in `/v1/*` is literal: it matches `/v1/*` and `/v1/*/x`, not `/v1/items`.

API-key matching requires HTTPS, the rule's port (443 without one), a matching host and
either no prefix, an
exact prefix, or a prefix followed by `/`. There is no percent-decoding during match:
`/repos/%7E` does not match prefix `/repos/~`; `/repos/ab` does not match `/repos/a`,
but `/repos/a/` and `/repos/a/x` do. A scope matches if any rule matches. With no prefix,
`/` and `/x/y` match. A login scope origin is exactly `https://<valid-host>` with
optional `:443`; `canonical_origin` removes that suffix, with no URL normalization.
A login target matches an origin with the same host, HTTPS and port 443; HTTP,
another host or port 444 does not match. A login target never matches an API-key scope,
and an API-key target never matches a login scope. Targets remain one concrete URL or
origin in the unchanged `secret.use` shape, never a wildcard or an array.

There are at most **8 rules per API key** and **4 origins per login**. Nine rules or
five origins are `limit_exceeded`. Existing per-field byte caps are unchanged: host
253, prefix 1,024, header name 64, query name 64, JSON pointer 256, username 256,
password 1,024 and API key 8,192 bytes. Location retains its legacy grammar:
`authorization_bearer`, `header:<token>`, `query:<ASCII alphanumeric/._- name>`, or
`json_pointer:<nonempty /-prefixed printable ASCII pointer>` with only `~0`/`~1`
escapes. Header names are RFC 9110 tokens; Host, Cookie, Content-Length and
Authorization are forbidden case-insensitively. Location is required for API keys and
absent for logins. Material and TOTP validation and limits remain as above.
With `authorization_bearer` the caller fills the key in after `Bearer`. After `token`, which
GitHub's older programs write, it may do so too: the place and the service are the same, and
the vault doesn't look at the word.
The Basic sign-in extension below also admits `authorization_basic:<user>` for
both single-host and multi-host API-key scopes, behind its separate creation gate.

The **first failing check** decides the refusal, in this order:

1. Transport shape (vault).
2. Entry count: over the maximum is `limit_exceeded`; a one-entry `origins` array is
   `invalid_params`.
3. Each entry in sent order: host grammar, host byte cap, prefix grammar, prefix byte
   cap (or the origin grammar and host cap for login entries).
4. A one-entry exact `rules` array (`invalid_params`).
5. Duplicates (`invalid_params`).
6. The public-suffix check (`invalid_params`).
7. Location grammar and byte cap (vault).

Byte-cap refusals are `limit_exceeded`; all other grammar refusals are
`invalid_params`. The crate owns checks 2–6. At `admin.secret_put`, existing operator
mapping remains: `invalid_params` becomes `invalid_credential_id`, and
`limit_exceeded` becomes a `limit_exceeded:` store message. CLI validation runs first,
names the field, and precedes reading material or contacting the daemon.

#### Public Suffix List and crate capabilities

Input `*.<base>` is refused exactly when `<base>` is itself a public suffix under the
pinned PSL prevailing-rule algorithm: ICANN **and PRIVATE**, wildcard and exception
rules, and the default `*` rule for unknown TLDs. PSL entries are compared after
ToASCII, so a U-label entry governs its A-label form. Thus `*.com`, `*.github.io` and
`*.xn--55qx5d.cn` are refused; `*.foo.github.io` and `*.x.test` are allowed. The PSL's
`*.ck` and `!www.ck` rules refuse `*.a.ck` but permit `*.www.ck`. Use-time matching
and stored decode never consult the PSL: an already stored `*.github.io` rule still
decodes and matches `a.github.io`, even if a newer snapshot would refuse its creation.

The pinned `psl_snapshot` identity is:

* URL: `https://raw.githubusercontent.com/publicsuffix/list/ab73a956765706dc3f42dbac5c7e48df2297e1ac/public_suffix_list.dat`
* Date: `2026-11-09`
* SHA-256: `7bd9c5479d1ac1a4118b982a3a05b65719e3215cb873474f9799af6222006da4`

`aft-secret-rules` (library `secret_rules`) is the single parser and matcher, with
these four capabilities for the vault:

* **Input parse:** all checks from entry count through PSL, with refusals mapping
  one-to-one to `invalid_params` or `limit_exceeded`.
* **Stored decode:** the same grammar and limits without PSL, interpreting emitted
  `path_prefix: ""` as absent.
* **Match:** one parsed scope against one `secret.use` target, for legacy and extended
  scopes alike.
* **Snapshot identity:** the PSL URL, date and SHA-256 above. The vault pins equality
  with the corpus identity, so a dependency update cannot silently change the PSL.

`UseTarget::matches` and `validate_scope` retain their signatures but delegate to this
crate; there is no second rule parser or matcher. The legacy `SecretScope::ApiKey`
and `SiteLogin` fields stay unchanged; extended scopes use new variants.

#### Statements, approval and listings

Extended scopes emit `ck-secret-use-statement/v3` or `ck-secret-flow-statement/v3`,
for both local and forwarded requests. The object retains every v1 field, replacing
`use` with `{rules: [{host, path_prefix}, …], location}` or `{origins: […]}`.
Flow API-key `use` also carries the existing sorted `methods` beside `rules`.
`asking_member_id` is present exactly for forwarded requests, with the asking member's
id, as in v2. Statements are RFC 8785 (JCS) bytes. Approval envelopes and signatures
are unchanged. Legacy local requests still use v1 and legacy forwarded requests v2.

At approval commit, `asking_member_id` presence and value must equal the pending
row's asker exactly. Tag checks happen per item branch after loading the row, not by
assuming that only a `/v2` tag can be forwarded. A Fonso approval requires exactly
use v1 for a legacy local row, v2 for a legacy forwarded row, or v3 for an extended
row, and compares `use` rebuilt from storage. A flow approve rebuilds and compares
the entire expected statement bytes with the row's v1/v2/v3 builder. Other cases
refuse the item `approval_invalid`.

For extended secrets a flow_id equal to **either v3 statement tag** is
`invalid_params`, local or forwarded. Request-time prechecks run before encoding,
so this is not `store_error`; commit repeats the check. The existing v2-tag rule
remains for every secret: a forwarded flow_id equal to either v2 tag is refused at
request and commit, while a local flow_id equal to a v2 tag remains accepted.

Delete carries no scope or asker. Unsynced deletes still use
`ck-secret-delete-statement/v1`; synced deletes from `secrets` use v2 with
`all_computers: true` and the sorted `items` set.
Its commit branch decodes no scope and removes even a corrupt extended row, its
grants and pending requests. A corrupt scope on an approve instead takes
`approval_quarantine`: the row becomes `corrupt`, one `SecretQuarantine` audit is
written, and the item is refused. A relaying asking vault still checks only the four
`approval_required` members (`status`, `request_id`, `statement_b64url`,
`expires_at_ms`) and never parses its statement.

An extended `secret.list` row carries `rules` and `location`, or `origins`, instead
of legacy `host`/`path_prefix`/`origin`; other row and grant fields are unchanged.
`permissions.list` renders `scope_label` as `use <name> on <host><prefix>, …` or
`fill <name> on <origin>, …`, in canonical order for **both Fonso and flow grants**. A Fonso's
grant that also covers [signing in](#signing-in-with-a-saved-login) reads
`sign in to <origin> with <name>` instead.
Legacy labels are unchanged. `ck auth secret list` prints one `rule=<host><prefix>`
token per canonical rule followed by `location=…`, or one `origin=<origin>` token
per canonical origin. Unreadable scope prints `<name> <kind> <state> scope=unreadable`.

#### Deposit and sealed-body byte encodings

Every field below uses `push_field`: its unsigned u64 little-endian byte length,
then its bytes. Text is UTF-8 without normalization. Extended **deposit AAD v2**
fields, in order, are `ck-secret-deposit-aad/v2`, deposit_id, member_id, name, kind,
entry count as **decimal ASCII**, then:

* API key: each rule's host and prefix-or-empty **in sent order**, then location.
* Login: each origin **in sent order**.

HPKE info (`cortexkit/claustrum/secret-deposit/v1`) and the
`ck-secret-deposit-plaintext/v1` material encoding are unchanged. The tombstone
digest covers the AAD, so reordering entries on a resend is `deposit_conflict`.
An exact resend remains `already_stored` if its original record is still live.

Extended **sealed body v2** fields are `ck-secret-sealed-body/v2`, kind, entry
count as a decimal-ASCII frame, then canonical rule host/prefix pairs and location,
or canonical origins, followed by the unchanged v1 material fields: one API-key
byte field, or username, password and otpauth-URI-or-empty. `record_version` stays
1. A row with `scope_json` set opens only a v2 body; a legacy row opens only a v1
body. A mismatch follows the existing `sealed_scope` refusal path. Master-key
rotation re-seals opened body bytes unchanged without reading scope columns.

#### Creation setting, precedence and persistence

The `settings` key `secret.multi_host` stores `"true"` or `"false"`. A missing row
reads as off until the daemon's next start writes one ([Switch defaults](#switch-defaults));
any other value or failed read is unreadable. Legacy creation never reads it. Off or unreadable refuses creation of an extended scope on deposit and
put with `secret_multi_host_disabled`: class **permanent**, form **result error**,
body `{"error":{"code":"secret_multi_host_disabled","class":"permanent"}}`.
It means creating a multi-host scope while `secret.multi_host` is off or
unreadable. The new `StoreOpError` for put has that same `wire_code`; its message
names `secret.multi_host` and `ck auth secret multi-host on` as the remedy.

`admin.secret_multi_host_set {v: 2, enabled: boolean}` uses the same schema version
as `admin.secret_phone_gate_set`. A changed value audits once as
`SecretMultiHostSet` (`secret_multi_host_set`), with payload `push_field("true")`
or `push_field("false")`; an unchanged value changes nothing, audits nothing and
replies `changed: false`. CLI `ck auth secret multi-host on|off` prints exactly
`multi-host setting on` or `multi-host setting off`. Lease-free `status` prints
`multi-host setting on|off|unreadable` with one of those final words; no store,
settings table or row means `multi-host setting off`.

Scope refusal order above comes before any transaction. Inside the deposit
transaction, tombstone replay (`already_stored` / `deposit_conflict`) precedes the
creation setting, which precedes member check, HPKE open and `name_exists`. Put
reads the setting inside the insert's `fenced_write` transaction, after the
home-role refusal (`local_create_allowed`) and before `name_exists`. Neither path
uses a cached value or relies on a CLI preflight. A setting refusal writes no
secret row, tombstone or `secret_store` audit: the identical deposit can succeed
once enabled. Disabling later stops new extended creation, not existing use.

Migration 35 appends nullable `scope_json`, rebuilding by create/copy/drop/rename
without rewriting migration 27 or `agent_secrets.sql`. It preserves every old
column and row, the name primary key and UNIQUE incarnation index, and leaves
other tables unchanged. The value is the JCS bytes of the canonical rules array
`[{host, path_prefix}, …]` or origins array; location stays in `location`.
For an API key the CHECK requires nonempty location, NULL origin, and either
non-NULL host with NULL scope_json, or NULL host/path_prefix with non-NULL
scope_json. For a login host/path_prefix/location are NULL, and exactly one of
origin and scope_json is non-NULL. Migration is forward-only, with a pre-migration
snapshot at deployment. No foreign keys, triggers or extra indexes are added.

Every scope reader uses `scope_json`: use load, approval commit, phone list,
permission rows for Fonsos and flows and operator listing. Put and deposit write it. Invalid
JSON, non-canonical bytes or order, duplicates, excess count or an exact-rule or
origin singleton are corrupt. Use refuses `sealed_scope`; phone `secret.list`
and `permissions.list` fail `store_error`; approve quarantines as above. Operator
delete reads no scope and can still delete. `list_agent_secrets_read_only` returns
raw scope_json without decoding (NULL below step 35), so `ck auth secret grants`
still lists and the lease-free operator list can identify unreadable rows. The
extended `secret_store` audit frames kind, incarnation, scope_json, location for
API keys and deposit_id for deposits; legacy payloads are unchanged.

CLI put accepts repeatable `--rule <host[:port][/prefix]>` for API keys. One exact rule
maps to legacy host/prefix; one wildcard, one rule with a port or multiple rules maps to
`rules`. `--host <host[:port]>` takes a port too, and an IPv6 address stands in brackets.
`--host`/`--path-prefix` remain and cannot mix with `--rule`. Repeatable `--origin`
maps one login origin to legacy `origin` and multiple to `origins`. Location
handling is unchanged. Help and the verb table must describe these forms.

#### Conformance corpus and its single writer

`scripts/secret-multi-host-vectors.py` is the **only writer** of
`crates/credentials-core/tests/vectors/multi-host/` and its `SHA256SUMS`. Regenerate
only with that generator and the claustrum repository owner's sign-off; never
hand-edit generated files.
The manifest lists the five JSON files in `shasum -a 256` format. Rust tests compare
parsed values reproduced by real encoders and have no multi-host write branch;
even `CK_EMIT_SECRET_VECTORS=1` must leave this directory byte-unchanged. A mismatch
is a code defect, not permission to rewrite the corpus.

`secret-scope-match-v1.json` is `{v, psl_snapshot: {url, date, sha256}, cases}`.
A case is `{case, form, kind, scope, target?, expect}`. `form: "input"` uses deposit
scope fields without location and goes through input parse; `form: "stored"` uses
emitted scope fields and goes through stored decode. `expect` is `"match"` or
`"no_match"`, with target `{scheme, host, port, path}` or `{origin}`, or
`{"scope_refused": "invalid_params"|"limit_exceeded"}` without a target. No gate,
location or store state belongs in this file. A refusal has one fault unless it
explicitly pins precedence. Stored cases include public-private suffix matching,
empty-prefix decoding and a refusal. A vault test stores accepted input cases
with the setting on and matches through use; input refusals must agree between
deposit and put (with operator mapping); stored cases exercise scope_json decode
and the use path's crate match call.

Vault-only cases live in `secret-approval-v3.json`, `secret-flow-approval-v3.json`,
`secret-deposit-v2.json` and `secret-list-v2.json`. Each names `operation` and
`setup`, including the creation setting where relevant; `expect` describes the
outcome or the named projection of a reply. Deposit byte samples carry unencrypted
params, fixed test-only material, AAD hex, plaintext hex and sealed-body hex; HPKE
envelope fields are omitted because the wrap is unchanged. Statement samples carry
the object, `statement_jcs_hex` (exact JCS bytes) and `statement_sha256`. The corpus
pins boundary counts, wildcard depth and PSL rules, legacy grammar and matching,
sent versus canonical order, missing versus empty prefixes, literal path stars,
list/permission labels, local versus forwarded v3 and reserved flow tags.

Implementation of extended-scope vault readers and writers waits until an
`aft-secret-rules` release passes this corpus and provides all four capabilities.
Existing published samples
outside `multi-host/` stay unchanged. New numeric count boundaries require tests
on both sides and registration in `docs/threshold-controls.txt` when implemented.

### Ports and IP addresses in API-key rules

Everywhere an API-key rule stands (`host` and `path_prefix`, beside `location` or as an entry
of `rules`), an optional `port` may stand beside `host`: an integer from 1 to 65535. Without
it the rule means 443. 443 is never written, and a rule that says it is `invalid_params`. No
statement, record, reply or sync entry gets a new version tag, and a rule without a port
keeps its bytes everywhere.

`host` may also be an IP address, in one spelling: IPv4 as four decimal numbers without
leading zeros, IPv6 compressed in lower case and without brackets. It takes no `*.`. Every
other spelling is refused, never translated, and so is a name made only of numbers, such as
`127.1`. These addresses are refused: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`,
`224.0.0.0/4`, `255.255.255.255`, `::`, `::1`, `fe80::/10`, `ff00::/8`, and IPv6 addresses
that carry an IPv4 address. Private networks are allowed. `aft-secret-rules` owns these
rules, like the rest of the grammar. A login origin has neither a port nor an address.

A person sees `<host>[:<port>]<path_prefix>`, with an IPv6 address in brackets:
`nas.home.example:8443/v1`, `192.0.2.10`, `[2001:db8::1]:8443`. The brackets never stand in
data.

**Order.** Rules sort by `(host, path_prefix, port)`, with a missing port counted as 443.
Rules that differ only in the port are different rules.

**One exact rule with a port.** The flat columns and the v1 byte forms have no place for a
port. Such a scope is therefore stored in `scope_json` as an array with one entry, and its
deposit and sealed body use the v2 byte forms. It is shown flat, with `port` beside `host`:
in `secret.list`, in `ck-secret-use-statement/v1` (`/v2` when forwarded, `/v4` in fleet
mode), `ck-secret-flow-statement`, permission records and synced values. It doesn't need
`secret.multi_host`. `admin.secret_put` takes it as `{host, path_prefix?, port, location}` or
in `rules`; send `rules`, because an older vault refuses that and could overlook `port`.
`secret.deposit` takes it only in `rules`.

**Bytes.** In the deposit AAD v2 and the sealed body v2, a rule with a port has one more field
after its prefix: the port as decimal ASCII without leading zeros. A rule without a port has
no such field. The sequence stays unambiguous: the entry count comes first, a host made only
of digits is refused, and a location is never digits only, so a field of digits after a
prefix can only be that rule's port.

**Capability.** Whoever can show and check such a rule declares `secret-rule-port/v1`; this
vault does. It saves a new secret whose rule names a port or an IP address, and files a card
for one, only if Approvals (`cingulate`) and Code Tools (`aft`) on this computer each list the
capability under `capabilities.provides` in `catalog.list`: the first shows the rule on the
card, the second gives the key to a command. Without both, or without an answer, the vault
refuses with `secret_port_unsupported` and stores nothing. The check comes after the
multi-host setting for a new secret and after the grant lookup for a use, so a use that a
permission already covers goes on. The offline command line can't ask and refuses as well.
A vault with fleet permissions refuses in the same way while the `cingulate-grant` version it
was built with can't sign such a rule: a key that can be saved but never used helps nobody.

**Automations.** An automation names a host and a path and always means port 443. For
`secret.request_flow_approval` and a flow-run `secret.use`, rules with a port don't exist. If
only a rule with a port covers the host, the answer is the refusal for a destination that the
secret doesn't cover. An IP address stands in a statement or a signed row only if the
automation asked for exactly that address. A vault in forwarded mode doesn't record which
address an approval showed, so there an automation can use an IP address only if it is the
key's one host on port 443. What remains is written as any scope: one exact rule flat, more
in `rules`.

**Stored rows.** A row whose address isn't allowed any more stays in every list, can't be
used and can be deleted. `secret.list` gives `unusable_reason: "address_refused"`, and
`permissions.list` gives the `scope_label` `use <name> on an address that isn't allowed any
more`. Any other damage is handled as before.

`crates/credentials-module/tests/fixtures/secret-rule-port-v1/` holds recorded requests,
replies and signed bytes. Approvals' cards for the same rules are vendored in
`crates/credentials-module/tests/fixtures/cingulate/secret-rule-port-v1/`.

### Basic sign-in and name-less web requests

Only `agent_api_key` secrets admit `authorization_basic:<user>`. The user-id is
1–128 ASCII bytes from `[A-Za-z0-9._@+-]`; an empty user-id, a colon, a non-ASCII
byte or any other character is `invalid_params`. A valid user-id of 129 bytes or
more is `limit_exceeded`. Single-host and multi-host scopes use the same grammar
and the existing scope matcher. The vault stores and releases the token bytes
unchanged. It never constructs an Authorization header: AFT constructs
`Basic base64(user:token)` from the location and released key bytes.

#### Creation gate

`secret.basic_auth` is on unless somebody turned it off ([Switch defaults](#switch-defaults)).
Only the exact stored text `true` is on; malformed values are unreadable and fail closed. While off or unreadable,
`secret.deposit` and `ck auth secret put` refuse a new Basic sign-in secret with
`secret_basic_auth_disabled`, class `permanent`, as a result error. The setting
check and insert share one write transaction: refusal leaves no secret, tombstone
or audit row. Like `secret.multi_host`, this gates creation only. Already-stored
Basic sign-in secrets remain usable after the setting is turned off.

`ck auth secret basic-auth on|off|status` mirrors the multi-host control.
`admin.secret_basic_auth_set {v: 2, enabled: boolean}` returns
`{"basic_auth":boolean,"changed":boolean}`. A real setting change writes one
`secret_basic_auth_set` audit row, no target, with payload `push_field("true")`
or `push_field("false")`; repeating the stored value writes none.
Status is read-only and prints `basic-auth setting on|off|unreadable`. The operator
refusal names `ck auth secret basic-auth on` as the remedy. The phone shows this
location as “Sign in as {user} with this token”.

<!-- golden:basic_auth.disabled -->
```json
{"error":{"code":"secret_basic_auth_disabled","class":"permanent"}}
```

#### Selection without a name

`secret.use` may omit `name` for a web-request target. Only `reserved:aft` in a
non-flow scope is admitted. Cerebellum, basal and other callers get the uniform
`not_found` result, and AFT in a flow scope gets `not_found` with reason `no_fonso`;
none of them gets an approval card. Explicit empty
or null names remain `invalid_params`, not selection requests.

<!-- golden:use.request.basic_auth_by_target -->
```json
{"stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"kind":"head","ref":"H","scope_epoch":7,"attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"scheme":"https","host":"x.test","path":"/repos/a/canary-token"}}
```

Inside the same transaction as the grant check, the home vault counts active
`agent_api_key` secrets with a location starting `authorization_basic:` whose
scope covers the target. Only HTTPS on the rule's port can match. Bearer, header, query,
JSON-pointer, login and local-program secrets are never candidates. Coverage,
not existing grants, decides ambiguity; overlapping rules on one secret count
as one candidate.

No candidate returns the `not_found` that the named path gives for an unknown name. One candidate
continues as a named request for that secret, with byte-identical replies,
pending-card reuse, grant checks, release and audit. More than one returns
`ambiguous`, class `permanent`, as a result error, without creating a card,
consuming a grant or writing a release audit.

<!-- golden:basic_auth.not_found -->
```json
{"error":{"code":"not_found","class":"permanent","reason":"unknown_name"}}
```

<!-- golden:basic_auth.ambiguous -->
```json
{"error":{"code":"ambiguous","class":"permanent"}}
```

Paired computers forward the name-less request unchanged to the home vault.
Selection happens only at the home, and `ambiguous` is relayed unchanged to the
asking computer. Approval remains per secret and Fonso scope, not per git
repository or operation: the card shows the selected secret's own host and path
prefix. An hour or session grant covers every request within that stored scope.

The producer-generated `secret-basic-auth-vectors-v1` pack under
`crates/credentials-core/tests/vectors/` pins deposit HPKE bytes, statements,
signed approvals, releases and refusals, with raw bytes, JSON and SHA-256 records.
Generate it with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core
--features test-support --test secret_basic_auth_vectors` on Linux. Samples must
be available to the phone reader before the creation setting is enabled.

### Local programs and SSH userauth

The switch `secret.local_programs` must be on, and it is unless somebody turned it off
([Switch defaults](#switch-defaults)). Only AFT may use the local
`secret.use` target or call the mutating `secret.ssh_sign` operation. Local targets
are closed objects; sudo requires a nonempty `purpose`, both `expects` and
`undoable`, and offers only `once`. The password is UTF-8, not base64:

<!-- golden:use.request.local_program -->
```json
{"name":"sudo","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"program":"sudo","use":"sudo_password","target":{"user":"root"},"command":"apt upgrade","workdir":"/home/alice","purpose":"update packages","expects":"password prompt","undoable":"no"}}
```

<!-- golden:use.result.released.local_program -->
```json
{"status":"released","kind":"local_program","use":"sudo_password","value":"example password"}
```

SSH signs only a strict RFC 4252 publickey userauth packet for an enrolled
Ed25519 key. The sample packet contains a public-key blob, not private material;
the vault also requires that blob to match the enrolled key. Requests and targets
are closed, and the target's user must equal the packet's user. SSH local-use
members are exactly `program`, `use`, `target`, `command`, and `workdir`.
Neither `secret.ssh_sign` params nor SSH local-use members accept `purpose`,
even an empty string.

<!-- golden:ssh_sign.request -->
```json
{"key":"signing:agent:ssh","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"user":"alice","host":"x.test","port":22},"command":"ssh server","workdir":"/home/alice","data":"AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHMgAAAAVhbGljZQAAAA5zc2gtY29ubmVjdGlvbgAAAAlwdWJsaWNrZXkBAAAAC3NzaC1lZDI1NTE5AAAAMwAAAAtzc2gtZWQyNTUxOQAAACAREREREREREREREREREREREREREREREREREREREREREQ"}
```

<!-- golden:ssh_sign.result.signed -->
```json
{"status":"signed","signature_b64url":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
```

The signature above is a 64-byte framing placeholder. Tests verify a real signature
over the exact packet. In forwarded mode, without a grant, the reply has the same
four members as `use.result.approval_required`, with a `ck-secret-local-use-statement/v1`
statement carrying the vault-authored key identity and fingerprint, not a secret name.
Fleet mode uses the reply described for `secret.use`, with `request_id` and `expires_at_ms`
and without a statement, its `pending_limit` with `reason: "declined"`, its way to wait and
its agent attribution rule.

Every `ck-secret-local-use-statement/v1` statement carries `agent_id`: a string
when the scope names a Fonso, or `null` otherwise. Sudo statements carry
`secret: {name, kind: "local_program", incarnation}`; SSH statements instead carry
`key: {credential_id, incarnation, fingerprint}`. These identities are supplied by
the vault, not the asking program. SSH statements and stored local-use members
omit `purpose`. Forwarded local-use statements add `asking_member_id` and keep the
`ck-secret-local-use-statement/v1` tag.

Card text (`command`, `workdir`, and sudo-only `purpose` and `expects`)
must be nonempty and contain no Cc, Cf, Zl or Zp characters. UTF-8 byte caps are
2048 for `command`, 1024 for `workdir`, and 512 each for `purpose` and `expects`;
`workdir` must start with `/`. Text is never normalized.

An SSH card's `key.credential_id` must start with `signing:` and have at least
one character after the prefix, be at most 256 UTF-8 bytes in total, contain no
Cc, Cf, Zl or Zp characters, and pass the deposit-id grammar (no `category:`
prefix or `|`). The same rule is checked when enrolling a key with `ssh-key
allow` (`admin.ssh_key_agent_allow`) and when building a local-use SSH statement.
An invalid card key id is refused as `invalid_params`.

Checks stop in this order: AFT admission; closed params and signing-id grammar;
feature switch; stamp and scope-only coverage; target, text and userauth grammar;
key enrollment, target coverage and public-key match; grant or approval. The first
three refusals write no diagnostics. Keys not enrolled with `ssh-key allow`, absent
keys, keys whose enrolled targets do not cover the request, and requests carrying
another public-key blob all answer the same `not_found` bytes. Local
`limit_exceeded` bodies use class `permanent`; the existing HTTPS API-key and
browser-login `secret.use` refusal framing defined above remains unchanged.

`federation.secret_ssh_sign` is a query whose closed params are exactly
`{aad, sender, call}`, with sender `aft` and call equal to `ssh_sign.request`.
Its AAD has the same fields as `federation.secret_use.aad`, but `secret_name`
contains the signing credential id and the digest binds the SSH call. Both computers'
feature switches must be on. The home requires the current pairing's `secret_use`
member grant before parsing, then repeats all local checks before receipt replay.

<!-- golden:federation.secret_ssh_sign.request -->
```json
{"aad":"{\"secret_name\":\"signing:agent:ssh\",\"requester\":\"fed-computer:11111111111111111111111111111111\",\"home\":\"fed-computer:22222222222222222222222222222222\",\"nonce\":\"0123456789abcdef0123456789abcdef\",\"recipient_key_id\":\"0123456789abcdef\",\"call_sha256\":\"f5423b5d919b1bc5cc8536adaaa4dcdfd7bc5d3651bfbfd3b7c71bdc132cf285\"}","sender":"aft","call":{"key":"signing:agent:ssh","stamp":{"owner":{"kind":"reserved","module_id":"prefrontal-core"},"ref":"H","scope_epoch":7,"kind":"head","attributes":{"agent_id":"agent-A"},"owner_authorized":true},"target":{"user":"alice","host":"x.test","port":22},"command":"ssh server","workdir":"/home/alice","data":"AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHMgAAAAVhbGljZQAAAA5zc2gtY29ubmVjdGlvbgAAAAlwdWJsaWNrZXkBAAAAC3NzaC1lZDI1NTE5AAAAMwAAAAtzc2gtZWQyNTUxOQAAACAREREREREREREREREREREREREREREREREREREREREREQ"}}
```

<!-- golden:federation.secret_ssh_sign.result.sealed -->
```json
{"status":"sealed","enc":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","ciphertext":"AA=="}
```

The sealed bytes are placeholders as in `federation.secret_use.result.sealed`.
Real SSH replies use HPKE info `cortexkit/claustrum/ssh-sign-release/v1`, never
`secret-release/v1`. Exact lost-reply retries replay the existing release receipt,
including for a consumed `once` grant, without another signature or approval card.

## 16. Vault connectors (`connectors.list`, `connectors.watch`)

Both management operations are queries. `connectors.watch` additionally declares
`delivery: "watch"`, so Callosum relays its held subscription. Parameters for both
are the closed empty object `{}`; admitted callers with other parameters receive
`invalid_params` on the Error lane. Admission precedes parameter decoding.

Only the trusted desktop (§ 20), `reserved:cingulate`, and the approver routes in the
matrix above may read connectors.

An approver bind must be `reserved:callosum`, have exactly `fed-phone:` or `fed-app:`
plus 32 lowercase hex digits as its harness, and carry no `ScopeKind::Federated` stamp.
It uses the same live member-mapping and phone-setting snapshot as the other paired operations.
With member mapping On and the phone setting Off it receives `phone_access_off`
(permanent); other gate failures receive the phone operations' uniform NF. Every
other non-admitted caller receives the desktop carrier refusal (OCR in the table).

### Listing

`connectors.list {}` returns this envelope inside the usual `result` wrapper:

```json
{
  "version": "<64 lowercase hex SHA-256>",
  "watch": true,
  "computer": "fed-computer:<32 lowercase hex>",
  "rows": [],
  "hidden_logins": [
    {"id": "oauth:anthropic", "home_computer": "fed-computer:<32 hex>", "home_computer_name": "Mac Studio"}
  ],
  "lost_logins": [
    {"id": "chatgpt:openai", "home_computer": "fed-computer:<32 hex>", "home_computer_name": "Old desk",
     "lost_at_ms": 1767657600000, "sign_in": {"provider": "openai"}}
  ]
}
```

`computer` is the vault's recorded federation self member, read as by `ck auth`,
and is omitted when none is recorded. [`hidden_logins` and
`lost_logins`](#logins-that-have-no-row) are omitted when empty. `version` hashes only the canonical rows:
sort rows by `id`, serialize compact UTF-8 JSON with lexicographically ordered object
keys and no whitespace, then lowercase-hex encode SHA-256 of those bytes. Token
bytes, refresh timestamps and record versions do not enter the projection.

One row is emitted for each refresh-adapter OAuth login (except `github_app`),
cookie, static API key, token key, and local `remote_records` login copy. Classification uses
the decoded record's kind and adapter, never its id. Vault-held signing and KEM
keys, opaque values, DSNs, GitHub App records, and the `module-runtime` group are
excluded; the runtime-group filter and credential permission ids share the
permissions-list implementation. An undecryptable quarantined record isn't listed,
because its kind can't be read, and the operator still sees it in `ck auth list`
and the vault's health counts.

| Field | Value |
|---|---|
| `id`, `incarnation` | The credential id and its current incarnation. |
| `kind` | `account`, `api_key` or `token_key`. |
| `name` | Catalog connector name, matched by the credential id before any `:<label>` suffix, without a trailing ` (API Key)` label. If no catalog connector name is available, use the Model Catalog name of the first matching stored provider id (in ascending order), then the credential id. Capped at 80 characters. The sign-in catalog keeps its full labels. |
| `label?` | Non-empty suffix after `<kind>:<provider>:` in the credential id; omitted when there is no suffix. |
| `added_at_ms?` | When the credential was first stored, in Unix milliseconds; for a login shared from another computer, when it was added to this computer. Omitted if the date was not recorded. |
| `provider?` | Token-key rows only: the token-key catalog provider, such as `appstoreconnect`. A different record kind at a `tokenkey:` id does not match that catalog row. |
| `resource?` | Exact MCP server URL, as in `credential.list_scoped`: the stored URL for a generic MCP login, or the catalog URL for a hosted MCP login. A copy of a generic MCP login carries the URL its home sent. Omitted when unavailable, including on a copy whose URL is [not known](#hub-login-lists). |
| `fusiform_provider_id?` | Projected from the API-key catalog row, login catalog row or provider registration, in that order. Subscription logins (including copies) use the [same mapping as `credential.list_scoped`](#provider-metadata-plan-tier-and-authentication-method). Omitted when unmapped or on company AI gateway rows. |
| `category?` | `llm-provider`, `llm-gateway` or `media-provider` → `ai_models`; otherwise `embedding-provider` → `embeddings`; otherwise `web-search` → `search`; otherwise `cloud-infrastructure` → `infrastructure`; otherwise `connector` → `connector`. Otherwise the optional login catalog category (Notion and Linear: `connector`, model logins: `ai_models`). Omitted when unknown, including for an ungrouped token key. |
| `scopes?` | Sorted granted OAuth scopes on a local Google Workspace, Slack or MCP sign-in, as in `credential.list_scoped`. Omitted when unknown. |
| `signed_in_at_ms?` | When a person's OAuth sign-in was last saved on this computer, in Unix milliseconds, as in `credential.list_scoped`. Omitted when unknown and on all copies. |
| `groups` | The record's stored categories (the same values `credential.list_scoped` rows carry as `categories`), sorted ascending; `[]` when none. Copied rows carry the categories the copy stores. |
| `gateway?` | Local company AI gateway keys only: `{name, vendor, base_url, auth: {header, scheme}, header_names: [...]}`. `name` is the gateway slug, `vendor` is an id from `login.providers` `gateway.vendors`, and `header_names` lists the sorted fixed-header names only, never their values. |
| `status` | `{state, reason?}` as below. |
| `setup` | Computer-only steps as below. |
| `permissions` | Sorted `cg_…` ids of the visible permissions/v1 credential grants that reach the row by exact id or group; audience grants never reach credentials. |
| `permission_labels?` | `connectors.list` on a paired phone's or desktop app's route only: `[{id, label}]`, one per `permissions` id in the same order, naming each permission's holder. See [Phone changes](#phone-changes-manage). |
| `identity?` | Account email, otherwise organization name, as plain text; omitted above 254 UTF-8 bytes. |
| `plan?` | `{tier, source, name?}` from the existing effective plan, with `source` `operator` or `detected`; absent when unknown. `name` is a display label only for recognized Fusiform provider and tier pairs. Uncatalogued rows use the first stored provider id (in ascending order) with a name for the tier. |
| `charge_basis?`, `charge_basis_source?` | Local rows only. The same [effective charge basis and source as `credential.list_scoped`](#provider-metadata-plan-tier-and-authentication-method): `metered_api` or `subscription_included` from `override`, `plan` or `method`. Both are omitted when unknown and on all copies. |
| `charge_allowance?` | Local rows only. The monthly free allowance object (`amount` and `unit` strings) on the row's `metered_api` override. Omitted when unset and on all copies. |
| `token_ends_at_ms?` | End of a local long-lived token in Unix milliseconds, emitted only with a current end-date row. Copies and token-key rows omit it. Minting a token from a token key does not change the connector row or watch `version`. |
| `condition?` | `{reason, since_ms, action_url?}` from the stored login condition. Omitted when none is set. |
| `home_computer?` | Copies only: `fed-computer:<32 lowercase hex>`, the member that holds the original login (the copy's stored home member). Local rows never carry it. |
| `this_computer_only?` | Local rows only: `true` when the key is [marked this computer only](#adminset_this_computer_only). Absent otherwise, never `false` or `null`; copies never carry it. Like every row member it is covered by `version`, so setting or clearing the mark changes `version` and wakes watchers. |
| `moving?` | Local rows only: `{to, since_ms}` while the login [is on its way](#moving-a-login-to-another-computer-federationlogin_move_) to the computer `to` (`fed-computer:<32 lowercase hex>`). Afterwards the row is a copy with `home_computer`. It is covered by `version`. |

Readers must accept replies without `label`, `added_at_ms`, or `plan.name`.
Access a module has through a key picked in its approved settings is not listed here.

#### Logins that have no row

Two optional members beside `rows` name logins that a person may miss. Older vaults omit both.
In each entry, `id` is the credential id, `home_computer` has the form it has on a row, and
`home_computer_name` is what the person calls that computer; it is omitted when the vault
doesn't know the name. Neither member says anything about the account.

**`hidden_logins`**: another computer shares a login whose id is taken here, so it isn't used
here. Usually a login of this computer has the id; it can also be the copy of a login from a
third computer. To have both, the person signs in to one of them under another id, on either
computer. An entry is left out when both logins are surely the same account and the login here
is active, because nothing is missing then. As soon as the login here isn't active, the next
read has the entry. Surely the same means: this vault knows both account ids and they are
equal, and for ChatGPT, whose account id is the workspace, both person ids too. If the vault
doesn't know one of them, it lists the login. For a login that was skipped by a vault from
before this member, that is so until this vault has read the other computer's list again.

**`lost_logins`**: the login lived on a computer that is no longer paired, and its copy went
from here at `lost_at_ms` (Unix milliseconds). An entry stays for 90 days, or until a login
with that id is here again, signed in here or shared by another computer. A person who doesn't
want it back drops it with `admin.lost_login_drop`: see [§ 20](#20-operatorop--desktop-vault-operations). `sign_in` is what
[`login.start`](#loginstart) takes beside this `id` and `replace: false` to sign in to it here:
`{provider, resource?}`, with `resource` only for a generic MCP server whose address the vault
knows. The provider's entry in `login.providers` says what else the person must give. `sign_in`
is omitted when an app can't start that sign-in, as with Cursor or Devin; `ck auth login` may
still offer it.

`version` covers neither member. A login that goes with its computer takes its row along, which
changes `version`. But **a login that becomes hidden wakes no watcher**, and a new name for its
computer doesn't either: both show at the next read. Read again when the person opens the page.

Status maps `active` to `ok`, `needs_reauth` to `needs_sign_in` for accounts and
`key_refused` for API keys and token keys, `retired` to `signed_out`, and `corrupt` to `damaged`.
Copies map their last home state the same way. Only non-`ok` rows may carry
`reason`: the newest existing authentication-event reason code, verbatim. No
reason is invented when there is no recorded reason.

Accounts have one setup step `{step:"sign_in", state:"done"|"needed",
where:"computer"}`, with `remedy:"sign_in_again"` only when needed. Keys use
`step:"key"` and `remedy:"replace_key"`. The step is done exactly when status is
`ok`. Copies also have `{step:"home", state:"done"|"needed"|"unknown",
where:"computer"}`: unknown when never fetched, done for the last successful
fetch (`ok`), needed otherwise. Unknown never means done.

Rows carry no `description`, `can`, `usedBy`, `settings`, `counts`, payload, token,
handle, key material or masked fragment. Reading computes stored metadata only:
no refresh, network call, OS permission prompt or background timer is started. The
one exception is the `catalog.list` read for `permission_labels` on a paired device's route.
A store failure is `result.error {code:"store_error", class:"transient"}`.

### Watching

`connectors.watch {}` uses the same held watch registry, the same limits (512 open
watches together, of which 64 read the store at a time), 250 ms commit-burst coalescing, cancellation, replacement,
route teardown and drain/shutdown behavior as `auth.watch_scoped`. The first
`StreamData` notice has `seq:1`; subsequent notices increment `seq` only if the
projected version changes:

```json
{"kind":"changed","epoch":"<process epoch>","seq":1,"version":"<rows hash>"}
```

Notices never carry rows: read again after a changed version. Refreshes that only
replace token bytes produce no notice; logout changes status/setup and therefore
the version. A change to a condition, including replacing just the link, also
changes the version. The projected `fusiform_provider_id` is part of the canonical
rows hash; adding, changing or removing it changes the version. The row's `groups`
are part of the canonical rows hash as well; adding, changing, or removing a group
changes the version. Changes to `moving`, `resource`, `scopes`, `signed_in_at_ms`, `token_ends_at_ms`, `charge_basis`,
`charge_basis_source` or `charge_allowance`, including appearance or omission,
also change the version.
A charge basis claim can expire and change the version without a vault write.
Adding, changing, or resolving a [sync conflict](#listing-duplicates-and-resolving-a-candidate)
changes the version as well. `auth.watch_scoped` hashes its separate scoped
inventory and key versions; it does not track the conflict member.
Notices may be dropped under load. Process epochs are random and reset on restart.
Drain finishes the held request with `StreamEnd`; route teardown/shutdown cancels
publication as for `auth.watch_scoped`. Capacity/draining refusal is the same NF.
Admission is rechecked before each watch snapshot; changing the phone setting Off
ends an existing phone watch with the same `phone_access_off` refusal.

The current inventory recording and its `SHA256SUMS` are in
`crates/credentials-module/tests/vectors/connectors-v2/`. It shows an embeddings
key, two individually labeled and dated OpenAI keys, recognized and unlisted
plan tiers, and a retired key with a Model Catalog name. `inventory-groups.json`
shows a DeepSeek key in both the models and search groups and a media-only fal key.
`other-computers.json` shows `hidden_logins` and `lost_logins`.

Remote MCP servers that use static header keys instead of OAuth store
`apikey:mcp-remote:<label>` in the `connector` group by default, with no default
routing provider ids. See [`apikey.create`](#apikeycreate) for the required label.

Earlier recordings and their `SHA256SUMS` remain in
`crates/credentials-module/tests/vectors/connectors-v1/`. Its `inventory.json` includes
an Anthropic login with identity and plan, a refused OpenAI key with its reason,
unmapped signed-out and damaged accounts, a home copy with its `home_computer`,
and no row for the signing key. The Anthropic login and its copy carry
`fusiform_provider_id: "anthropic"`; the refused key carries `"openai"`. The copy
carries `embedding-provider` among its `groups`; the unmapped key carries `[]`.
`empty.json`, `watch.json`, and `phone-access-off.json` cover the other admitted
shapes. The `*.refused.unstamped.json` samples record carrier refusals here and in § 16a.
`gateway.metadata.json` shows the gateway metadata beside a catalog API key;
`gateway.json` is the original recording without the added fields.
Both sets are tested through the real route handler. The v1 drift test projects
the live rows back to the original display shape and fixes the random watch epoch.

## 16a. Plugins list and sign-in catalog (`enrollment.list`, `login.providers`)

Both are queries with the same admission as `connectors.list` (§ 16). On an
admitted route, params are the closed empty object `{}`; anything else gets the
transport `invalid_params` `Error`. A store failure is
`result.error {code:"store_error", class:"transient"}`.
Neither starts a network call or a background timer.

### `enrollment.list`

Returns `{"pending": [...], "enrolled": [...]}`:

- `pending` lists only live pending enrollments (pending and before their expiry),
  sorted by `created_at_ms`, then `request_id`. Each row has `request_id`,
  `proposed_name`, `display_name` (omitted when absent), `requested_grants` (an
  array of `{selector_kind, selector, operation}`), `created_at_ms`,
  `expires_at_ms` and `access_request`. `access_request` is `null`, or
  `{request_id, card}` for the live desktop access request (§ 20a) of that
  enrollment, where `card` is `"open"` while its approval card is open in Cingulate
  and `"unavailable"` otherwise (not yet filed, or no longer open).
- `enrolled` lists live enrolled plugins sorted by `name`. Each row has `name`,
  `display_name` (omitted when absent), `approved_at_ms` and `last_used_ms` (`null`
  when never used).

No request secret, token or token hash appears. `last_used_ms` is written after a
plugin's scoped call, authorized by its enrollment token, has succeeded and
committed, at most once every 60 seconds, and only on the enrollment the token
belongs to: a plugin enrolled again under the same name never shows an earlier
plugin's time. A failed last-use write does not change the call's reply.

### `login.providers`

Returns `{"providers": [...], "gateway"?: {...}}`. `providers` has one row per
sign-in the desktop can start, plus the token-key row, sorted by `id`. Several rows may share a
`provider` (for example `chatgpt:openai` and `apikey:openai`). A row is listed
when `login.start` with that `provider` and `id` would start it, supplying `resource`
when required. The daemon
does not serve the Cursor, Devin, Snowflake, and DigitalOcean
sign-in drivers, so those rows are absent. Gemini CLI (`oauth:google`, provider
`google`) and Antigravity (`antigravity:google`, provider `antigravity`) are
`browser` rows, and `apikey:google` is a `key` row. App
Store Connect is the exception to the `login.start` rule and uses
[`key.create`](#keycreate).

| Field | Value |
|---|---|
| `id` | The entry's default login id. For `mcp`, `oauth:mcp` is the base id; omit `id` at start to derive an id from the server host. |
| `provider` | The provider name for `login.start`. |
| `display_name` | The API-key entry's name, or the login's connector name, falling back to `provider`. |
| `mode` | `key`, `device` or `browser`. `key` and `device` match `login.start`'s `mode`; `browser` covers its `loopback` and `paste` modes. |
| `device_option` | `true` when a `browser` row also accepts `device: true`. |
| `account_id` | `required` when the key row prompts for an account id (send it as `account_id`), otherwise `none`. |
| `key_url?` | Single-field `key` rows: the provider's `https` page where a person makes the key. Absent when the vault knows only documentation or a page on a host that a person can't recognise. For GitHub it opens the token form with the needed read permissions filled in. Show it beside the key field. |
| `note?` | Single-field `key` rows: a sentence to read before entering the key (today only `apikey:google`). Absent for every other row, never `null` or empty. Show it above the key field, as it is. |
| `fields?` | Token-key rows only: an ordered list of `{name, label, kind, max_bytes}` objects for the key-entry form. |
| `media_choice?` | `true` for a `key` row whose default groups include `media-provider` while `media_keys_for_new_keys` is `"ask"`. Omitted for all other rows, including all rows at `"automatic"`. |
| `resource_required?` | `true` only for `mcp`: ask for a server URL and send it as `login.start`'s `resource`. Omitted on all other rows. |
| `client?` | `"own"` when the sign-in uses the person's own OAuth app (today `google-workspace` and `slack`). A first sign-in to a new id needs their client ID and secret, sent as `login.start`'s `client_id` and `client_secret`. Re-consent, signing in again on an existing id with `replace: true`, omits both and reuses the saved client. Absent for every other row. Ignore values you do not know. |
| `warning?` | `{text, rules: {title, url}, instead?}` when the provider forbids using this sign-in in other companies' apps (today `oauth:anthropic` and `antigravity:google`). Absent for every other row. |

Before a **new** sign-in with a row that has `warning`, show `text` unchanged, a link to
`rules.url` named `rules.title`, and two choices: “Use an API key instead”, which opens the
row whose `id` is `instead`, and “Sign in anyway”. Leave the first choice out when `instead`
is absent. Signing in again to an existing id (`replace: true`) doesn't show it. The vault
doesn't check that a person saw it: `login.start` is the same with or without the warning.
Showing it is off for now in `ck auth` and in every app, until the switch in each is turned on.
Recorded replies: [login-warning-v1](../crates/credentials-module/tests/fixtures/login-warning-v1/).

Recorded replies for both routes: [login-providers-own-client-v1](../crates/credentials-module/tests/fixtures/login-providers-own-client-v1/).

Recorded replies with `note`: [login-provider-note-v1](../crates/credentials-module/tests/fixtures/login-provider-note-v1/).

When `media_choice` is present, offer a voice-and-media choice defaulting to off
and send the answer as `media` in `login.start` or `key.create`, as appropriate
for the row. The catalog is advisory: the recorded setting at commit governs
the create.

| Provider | Default id | Display name | Mode | Device option | Account id |
|---|---|---|---|---|---|
| `notion` | `oauth:notion` | Notion | `browser` | `false` | `none` |
| `linear` | `oauth:linear` | Linear | `browser` | `false` | `none` |
| `atlassian` | `oauth:atlassian` | Atlassian | `browser` | `false` | `none` |
| `canva` | `oauth:canva` | Canva | `browser` | `false` | `none` |
| `stripe` | `oauth:stripe` | Stripe | `browser` | `false` | `none` |
| `vercel` | `oauth:vercel` | Vercel | `browser` | `false` | `none` |
| `figma` | `oauth:figma` | Figma | `browser` | `false` | `none` |
| `supabase` | `oauth:supabase` | Supabase | `browser` | `false` | `none` |
| `mcp` | `oauth:mcp:<host>` | MCP server | `browser` | `false` | `none` |
| `appstoreconnect` | `tokenkey:appstoreconnect` | App Store Connect | `key` | `false` | `none` |

App Store Connect's field order is `issuer_id` (Issuer ID, `text`, 36 bytes),
`key_id` (Key ID, `text`, 10 bytes), and `private_key` (Private key (.p8),
`file`, 4096 bytes).

A token-key field with `kind: "text"` in `connect.describe` or `login.providers`
is a name or identifier that may be shown while typed, never secret material. A
missing, unknown, or other kind gives no such permission. All fields are still
protected in transit and storage.

All eight hosted MCP sign-ins store `oauth` credentials with group and inventory
category `connector`. Each uses its provider name as the default routing provider
id, including for labeled ids.

`mcp-remote` static keys appear in connector inventory, but are not a
`login.providers` offering.

`gateway`, when present, supplies the desktop's company AI gateway form choices:

- `kinds`: `{name, auth_header, auth_scheme}` entries for LiteLLM, Portkey, and
  Cloudflare AI Gateway. The app supplies its own “Other” choice for manual auth.
- `vendors`: `{id, name}` entries with the model vendors' routing ids and display
  names, Anthropic first and then ascending by id. Send `id` as `gateway.create`
  `vendor`, not the display name.

Historical samples of both reply shapes, recorded from the handlers, are in
`crates/credentials-module/tests/vectors/vault-access-approval-vectors-v1/`
(§ 20a). `login-providers.gateway.json` records the reply with the optional member.
These samples predate the `client` member and omit it.

## 16b. Browse and clone from the CortexKit GitHub App

These are Query operations. The vault uses this computer's account machine key to
obtain a worker token for `cortexkit-webhook-relay`. It sends that token only to the
CortexKit webhook relay. The GitHub App's private key stays at the relay.

| Operation | Exact params | Success under `result` |
|---|---|---|
| `github.installations` | `{}` | `{installations:[{installation_id, account_login, account_type, contents_read}]}` |
| `github.installation_repositories` | `{installation_id, cursor?}` | `{repositories:[{full_name, private, default_branch}], cursor?}` |
| `credential.installation_token` | `{installation_id, repository}` | `{token, expires_at_ms, repositories, permissions}` |

Installation IDs are positive integers. Account types are `User` and `Organization`;
`contents_read` and `private` are booleans. The other row fields are strings. The
repository picker returns at most 100 rows per page. Give the next call the opaque
`cursor` string exactly as returned; when the cursor is absent there are no more pages.
The picker reads neither mint nor return GitHub installation tokens. Both require the
daemon's live trusted-desktop stamp; unstamped requests, including from phone carriers
and Cingulate, receive transport `operator_carrier_required` before any lookup.

Only `reserved:entorhinal` can mint. It needs an exact `installation_token`
grant on `opaque:cortexkit-github`, supplied either by the hand-grant command below or
by its admitted module declaration. Neither a `read` grant, a category or audience
selector, nor an enrollment token substitutes. Migration 60 adds the exact-only
operation to the existing grants table. At startup the daemon creates the fixed opaque
record if missing; its payload is the relay origin, not credential material.

Entorhinal's approved `provider_declarations.claustrum` entry can declare exactly this
grant and no other installation-token tuple:

```json
{"v":1,"grants":[{"exact":"opaque:cortexkit-github","operation":"installation_token"}]}
```

Another principal, selector kind or exact id is skipped like any other undeclarable
operation. The declaration follows the first-party own-route admission rules in §2.2,
confers authority only for that bind, creates no `read_grants` row, and appears in
`ck auth grants --declared`. The hand grant still works and appears in `ck auth grants`:

```sh
ck auth grant --principal reserved:entorhinal --selector-kind exact \
  --selector opaque:cortexkit-github --operation installation_token
```

Pass the repository's `owner/name` string as shown by the picker, with a maximum of
140 ASCII bytes. The vault forwards exactly `{"repository":"owner/name"}` to the relay's
token endpoint, with the installation ID in the path. On success `repositories` is
exactly `[repository]`, `permissions` is `{"contents":"read"}` with optional
`"metadata":"read"`, and `expires_at_ms` is a future Unix timestamp in milliseconds.
The vault mints on every call, never caches a token and never falls back to a broader
one. It rechecks the grant and the fixed row before release and commits one
`credential.installation_token` audit row with target
`opaque:cortexkit-github|<installation_id>:<repository>` and actor `reserved:entorhinal`.
The audit row and logs never include the token or its hash.

Malformed params receive transport `invalid_params`. The following application
refusals appear under `result.error`. No refusal includes a token or a relay error body.

| Class | Code | Meaning |
|---|---|---|
| `permanent` | `not_found` | The token caller, exact grant or fixed record is missing or not eligible. |
| `permanent` | `installation_not_bound` | The account does not have this installation. |
| `permanent` | `repository_not_in_installation` | The installation does not cover this repository. |
| `permanent` | `permission_not_accepted` | The installation has not accepted contents read. |
| `permanent` | `installation_suspended` | The installation is suspended. |
| `permanent` | `account_inactive` | The account is inactive. |
| `permanent` | `scope_mismatch` | The mint reply did not confirm the requested scope or a usable, unexpired token. |
| `permanent` | `invalid_request` | The relay refused the vault's request. |
| `auth_required` | `account_sign_in_required` | Sign in again on this computer so it can authenticate to the relay. |
| `auth_required` | `step_up_required` | The relay requires a stronger account sign-in. |
| `transient` | `rate_limited` | The relay's per-account limit was reached; follow `retry_after_ms` when present. |
| `transient` | `github_unavailable` | The relay or GitHub is unavailable, the relay reply cannot be used, or these routes are not enabled yet. Follow `retry_after_ms` when present. |
| `transient` | `store_error` | The vault could not check the grant or commit the audit row. |

When the relay's routes are off, `github_unavailable` also carries the message
`GitHub repository access isn't turned on yet`. Vault tests replay the CortexKit
relay's recorded responses from `crates/credentials-module/tests/fixtures/relay-github-installations-v1/`.
Producer-generated vault replies for these picker reads are pinned in `crates/credentials-module/tests/fixtures/github-picker-v1/`.
The adjacent `SOURCE` records the upstream commit and SHA-256. Synthetic cases cover
local admission and scope checks as well as relay refusals not in the recording.

## 17. GitHub bot approval cards

`manifest.propose_bindings` and `manifest.propose_groups` are Mutations for
`reserved:plexus`, on the vault that holds the Fonso secrets and on any vault that has
completed the secrets switch to fleet mode. Admission precedes parameter decoding. Invalid parameters are a transport `Error` with code
`invalid_params` and no class. Other refusals are `Response` frames with
`result.error.{code, class}`. A non-admitted call receives uniform `not_found`.

#### One card for each bot

`manifest.propose_bindings` keeps one approval card for each bot and makes it ask for
the repositories that still need a permission, at most 64 at a time. Service Connections
calls it for every bot each time it compares the bot's repositories with its permissions,
also with an empty list and without a change. It does not call when it could not read the installation or when the Fonso lives on another
computer, so an empty list always means that there are none.

The parameters are exactly:

- `agent_id`: 1–128 bytes from `[A-Za-z0-9_-]`.
- `app_id`: a positive integer.
- `app_slug`: 1–100 bytes from `[a-z0-9-]`.
- `repos`: the complete list of `owner/name`, each time: every repository that the App
  can see and that has no permission yet, without archived ones. 0 to 1,000 names, as
  many as the vault reads of an installation. The list must never be cut to what fits on
  one card, because a declined repository that is missing from it is forgotten and asked
  again. Two names that differ only in case are the same name, and a repeated name is
  `invalid_params`, as is a 1,001st.

A vault that accepts more than 64 names advertises `bot-binding-proposals-1000/v1`. An
older vault answers `invalid_params` to a 65th.

The operation has no size limit of its own below the frame's. A name has at most 201 bytes,
so the longest valid list takes about 204 KB; a request frame can carry 64 MiB. The longest
reply takes about 300 KB of the 4 MiB that a reply frame can have.

The vault checks Entorhinal’s `agent.github_identity` for the supplied Fonso. The
reply must be an App identity with the same id, slug and `github_app:<app_slug>`
credential reference, and the vault’s recorded App holder must be that Fonso.
If `repos` is not empty, the vault reads the App’s installation from GitHub once.
Both selections, `selected` and `all`, are accepted, because a person approves every
repository on the card. An empty list asks nothing of GitHub, so the card of an App
that is gone from GitHub can still be taken back. `fleet_unnamed` also applies only to
a list with repositories, on a removed computer too.

Each repository gets the first status that fits:

| `status` | Meaning | On the card |
|---|---|---|
| `already_bound` | A live permission of this bot covers it. | no |
| `declined` | The person said no to it, and it has been in every list since. | no |
| `refused`, `code: "not_installed"` | The App does not see it. | no |
| `refused`, `code: "archived"` | It is archived at GitHub. | no |
| `refused`, `code: "repository_unsupported"` | Permission cards can't name this repository yet. | no |
| `refused`, `code: "bound_to_other_agent"` | Another Fonso has it. | no |
| `refused`, `code: "repository_pending_other_agent"` | The open card of another Fonso's bot asks for it. | no |
| `pending` | It is asked on the card that the reply names, or by a later call when that card is already answered or full. | yes, if it fits |

Every `refused` entry has `class: "permanent"`. A refused repository does not affect the
others.

For the `pending` repositories the vault keeps at most one open card for each `app_id`. A
card asks for as many repositories as fit, up to 64 rows and 65,536 bytes of canonical
grant payload, in the byte order of their lower-case names. A row is never split.
The others wait for the next card and are `pending` as well; the reply doesn't say
which ones wait.

- No `pending` repository: the open card is withdrawn.
- The open card asks for the same repositories as a new one would: that card, and nothing
  new.
- The open card is full and all its repositories are still `pending`: that card, also when
  a new repository comes before them by name.
- Otherwise: a new card, and the old card is withdrawn.
- A card that the person has answered but whose signed record has not arrived is neither
  replaced nor withdrawn. The reply names it, also for an empty list.
- While a card asks to [keep the permissions from before a join](#keeping-permissions-after-a-join)
  and this bot is on it, the reply names that card, also for an empty list. `pending` then
  means that it is asked there or by a later call. The vault files no other card for the bot.

A card the person declines puts its repositories on the bot's declined list. A repository
leaves that list when a call for this bot comes without it. So taking a repository off the
App at GitHub and adding it again asks again, also when the vault reads the decline only
after the list without it: a late decline counts for the repositories of the card that
have been in every list since. An expired card is no decline, and the next
call asks again.

The result is exactly:

```json
{"status": "pending", "proposal_id": "…", "grant_id": "…", "card_id": "…",
 "repos": [{"repo": "owner/a", "status": "pending"},
           {"repo": "owner/b", "status": "refused", "code": "not_installed", "class": "permanent"}]}
```

`repos` has one entry for each requested name, in the order of the request and with the
name as requested. `status` is `pending`, or `none` when no card is open; with `none` the
three ids are absent. `card_id` is `null` until the vault knows the card's id.

A refusal of the whole call changes nothing, and an open card stays as it is. See
[domain refusals](#domain-refusals). `not_installed` for the whole call means that
the App has no installation at all.

The vault takes a card back with `consent.withdraw` on the route that files cards, and the
card disappears on every device. If the person answered it first, the answer counts: an
approval applies when its signed record arrives, and a decline reaches the declined list
for the repositories that no list has left out since.
The vault repeats a withdrawal that did not get through until the card's own delivery
deadline. If the filing reply of such a card was lost, the vault reads the answer feed and
sends the same filing again to learn the card's id, and then withdraws it. A card that Approvals
no longer has is [filed again](#cards-that-approvals-has-lost) without another call.

See the [recorded replies](../crates/credentials-module/tests/fixtures/manifest-propose-bindings-v1/)
and those [for more than 64 names](../crates/credentials-module/tests/fixtures/manifest-propose-bindings-1000-v1/).

#### One card for new groups

`manifest.propose_groups {}` asks for the groups that the vault has learned since the bots
got their permissions. GitHub vocabulary v1.5 adds Cancel and repeat test runs
and Start test runs and releases. Version 1.6 adds Delete harmful comments from
strangers. Version 1.7 adds Set labels on other people's issues. Service
Connections calls it at its regular look, after its
calls of `manifest.propose_bindings`. A vault that serves it advertises
`bot-group-proposals/v1`. Admission is as for `manifest.propose_bindings`. The
parameters are an empty object; anything else is `invalid_params`.

The vault takes every live permission of a bot in a repository that lacks one of these
groups, and drops:

- a group that the person said no to for this bot, this repository and this group digest;
- a group whose GitHub permissions the App's installation doesn't have. Both test-run
  groups need `actions: write`. Deleting comments needs `issues: write`,
  `pull_requests: write` and `metadata: read`. Labeling other people's issues
  needs `issues: write` and, for the issue lookup, `pull_requests: read`.

All that is left goes on one card for all bots. A row names the holder, bot and repository,
and only the missing groups. Read, Change and Send are never on this card. Otherwise it is a
card like those for repositories: `grant-payload/v2`, `decision: "use"`, no replacements, no
grant expiry, only this computer, open for 24 hours. A card has at most 64 rows and 65,536
bytes of canonical grant payload. The vault takes whole rows in row-key order. The rows beyond
either limit go on the next card, after this one is answered.

At most one such card is open:

- The same rows as on the open card: that card, whatever their order. A full card also stays
  when more rows are waiting.
- Other rows: a new card, and the old one is withdrawn.
- No rows: the open card is withdrawn.
- A card that the person has answered but whose signed record has not arrived is neither
  replaced nor withdrawn.

A computer that was [removed from the account](#a-computer-that-was-removed-from-the-account)
answers like one whose group has no name yet: `{"status":"none","rows":0}`. It files no new
card and withdraws an open one that nobody has answered, because a yes would not count. After
the computer is back, the next look asks again.

A yes adds a second grant beside the bot's first. Nothing is replaced, so a no or a lost
record takes nothing away. The bot's repository is `already_bound` for
`manifest.propose_bindings` with or without these groups, and
[`bot_grants.active`](#reading-and-watching-bot-grants) doesn't change: it lists bots and
repositories, never groups. The groups show in `permissions.list` and decide
`credential.policy_token`.

A no is remembered for each row and group of the card and never asked again by itself. So is
the removal of the [row for starting](#the-row-for-starting-test-runs),
the [row for deleting comments](#the-row-for-deleting-comments) or the
[row for labeling issues](#the-row-for-labeling-issues). To get
such a group after all, a person removes the bot's row for the repository on the Permissions
page and approves the card for that repository that follows; that yes also clears the no.

The vault reads each App's installation at most once an hour, and again after five minutes if
GitHub could not be read. A look by `manifest.propose_bindings` counts, too. While an
installation can't be read, its rows stay on the open card and none are added; the other bots
are not affected. So the card can appear up to an hour after a person accepts the new
permission at GitHub.

The result is exactly `{"status": "none", "rows": 0}` or
`{"status": "pending", "card_id": "…", "rows": 39}`. `rows` is the number of rows on the open
card. `card_id` is `null` until the vault knows the card's id. The refusals are listed under
[domain refusals](#domain-refusals). `grant_revocations_pending` means that permissions may
have been removed while this vault was off and it doesn't know them yet, or that the fleet is
[paused](#pause-after-recovery-and-adoption); a yes must not outlive a removal. A refusal
leaves the open card as it is.

See the [recorded replies](../crates/credentials-module/tests/fixtures/manifest-propose-groups-v1/).

### Domain refusals

All codes below are `Response` `result.error` refusals with the indicated class.
In addition, callers outside each operation's admitted principal receive uniform
`not_found`/`permanent`. Params-shape failures remain classless transport
`invalid_params` errors, not entries in this table.

| Operation | Class | Codes and conditions |
|---|---|---|
| `manifest.propose_bindings` | `permanent` | `not_found` (not the home); `identity_mismatch`; `holder_not_bound`; `not_installed` (the App has no installation); `installation_unusable`; `installation_too_large`; `installation_permissions_invalid` |
| `manifest.propose_bindings` | `transient` | `fleet_unnamed`; `identity_unavailable`; `github_unavailable`; `store_error` |
| `manifest.propose_groups` | `permanent` | `not_found` (not the home) |
| `manifest.propose_groups` | `transient` | `grant_revocations_pending`; `github_unavailable` (the 60 s ran out before anything was written); `store_error` |
### Fonso SSH enrollment admin operations

`admin.ssh_key_agent_allow` takes `{v: 2, id, targets}`; `id` names a local
`signing:` Ed25519 credential. Each target contains only `{host, user?, port?}`:
canonical lowercase DNS, IPv4 or canonical unbracketed IPv6 host, optional ASCII
login name, and optional integer port 1–65535. There must be 1–16 unique targets.
The operation replaces, never unions, the complete set inside the sealed record's
additive `agent_ssh: {targets}` member. `admin.ssh_key_agent_deny` takes
`{v: 2, id}` and removes that member. Both return `{targets: [...]}`; deny returns
an empty array. An identical repeat changes nothing and writes no audit row.
Allow requires `secret.local_programs` on (`secret_local_programs_disabled` when
off or unreadable); deny works in either state. Both use the existing online
admin authentication or offline writer lease. Online, the credential's lock
serializes enrollment changes with other operations on the same key.

CLI forms are `ck auth ssh-key allow <id> --target [user@]host[:port]...` (repeat
the target flag) and `ck auth ssh-key deny <id>`. IPv6 must be bracketed on the
CLI even without a port: `[2001:db8::1]`, `root@[2001:db8::1]:22`. Brackets are
not stored. Both print the resulting target object as JSON.

Generic create and overwrite operations refuse incoming `agent_ssh` with
`invalid_params`. Every successful `signing:` overwrite stores an unenrolled key.
Enrollment changes, signing-key replacement and removal atomically delete grants
and pending requests addressed to the credential id, regardless of whether the old
envelope can be decoded. Receipts for its incarnation remain until expiry with
`aad_sha256 = "invalidated"` and empty `enc` and `ciphertext`, keeping the old
requester/nonce occupied. Re-enrollment never restores old authority.

## 17a. GitHub bot permission reads

### Reading and watching bot grants

`bot_grants.active {}` and `bot_grants.watch {}` admit only `reserved:plexus`,
before decoding parameters, and are served on Single and Home vaults and on any
vault that has completed the secrets switch to fleet mode. They do not relay. A non-serving role receives `not_found`/`permanent`. A watch uses
one subscription per route and the shared limit of 64, `STREAM_END` on replacement,
terminal `cancelled` on `CANCEL`, approximately 250 ms coalescing and sheddable notices.

`bot_grants.active` returns exactly `{mode, generation, bindings}` with `mode: "grants"`.
Bindings are `[{service: "github", agent, identity: "github_app:<slug>", resources}]` with
sorted lowercase `owner/name` resources. `agent` is the recorded bot holder.
The view uses the inventory after the grants-mode holder rule and ignores the
fleet pause. A binding includes a repository while any of its rows survives;
removed and expired rows do not contribute.

Every commit that changes this view advances `generation`. An apply followed by a
revoke advances it twice even if a watch coalesces both writes and the bindings
are back to their starting value. A read or watch also advances the generation if
expiry changes the view without a write. Expiry of one contributing row does not
change it if another still covers the same binding and repository. Two snapshots
at the same generation have the same bindings.

After a start, and after a change of the bus account, the vault doesn't know yet which
permissions were removed in the meantime. While that would leave out a grant,
`bot_grants.active` waits up to 2 seconds and then answers `grant_revocations_pending`
(transient), and so does a new `bot_grants.watch`, without waiting. An open watch sends
nothing until the bindings are complete again. Keep the bindings you have, and ask again.
Changes made in that time advance the generation together, at most once.

A watch body is exactly `{mode, generation, kind: "changed", epoch, seq}`.
Sequence 1 is the opening snapshot. Re-read `bot_grants.active` to get bindings;
later notices carry no bindings. Service Connections routes bot calls from this view,
and the AFT shim uses the embedded vocabulary and grants.
See the [snapshot and watch samples](../crates/credentials-module/tests/fixtures/bot-grants-switch-v1/#cases).

### Historical GitHub bot audit rows

Earlier vaults wrote these operation names. The audit reader and chain verifier
still recognize them; approvals and token use do not write them now.

| Audit operation | What the row recorded |
|---|---|
| `gh_manifest_propose`, `gh_manifest_proposal_state` | Creation and settlement of a signed GitHub command-list proposal. |
| `gh_manifest_sign`, `gh_manifest_store` | Signing and storing a GitHub command list. |
| `gh_manifest_activation`, `gh_manifest_retire` | Recording a computer's active command list or taking it out of service. |
| `gh_manifest_one_tap_set` | Changing whether one-tap approval was enabled. |
| `agent_policy_sign`, `agent_policy_store` | Signing and storing a bot policy. |
| `agent_policy_switch` | Switching from signed policy to approval cards. |
| `gh_binding_change`, `github_app.owner_record` | Changing a signed repository binding or recording an existing App's owner from policy. |
| `broker_action_request`, `broker_action_approve`, `broker_action_issue` | Requesting, approving and releasing a token under the signed policy. |
| `broker_action_withdraw` | Withdrawing a pending action request. |

### Policy-narrowed GitHub token

`credential.policy_token` is a Query, not a watch. It takes a closed object
`{identity, service, kind, resource, policy_version?, action?, action_digest?}`.
`identity` is a credential ID, not a handle. `kind` names one request kind, not
an action. `policy_version`, if present, must be a signed 64-bit integer;
`null` and other types get transport `invalid_params`. The other members are strings.
Only `reserved:plexus` and `reserved:aft` may call it; other callers get
`not_found`/`permanent` before parameter decoding. The Query is never relayed.

The vault advertises `policy-token-mode/v1`. Bot permissions come only from
approved cards. At startup the vault writes `grants` in `authorization.mode`
for compatibility with the previous version; it does not consult the setting.

The manifest also advertises action-pair support as `policy-token-action/v1`.
`action` names an action ID in the published GitHub vocabulary;
`action_digest` is the action's exact `definition_digest` string from that vocabulary.

Before using a cache entry or making a GitHub request, the vault checks:

1. The vault must serve as Single or Home, or have completed the secrets switch
   to fleet mode. Forwarding vaults get `not_found`/`permanent`.
   A request that does not decode (including unknown fields) gets transport
   `invalid_params` on a serving vault.
2. The attested caller must have a persisted exact `policy_token` grant on
   `identity` and `service` must be `github`. Otherwise the vault returns
   `not_found`/`permanent`. A `read` grant does not suffice, and `policy_token`
   does not grant `read`.
3. If either action member is present, both fields must be strings and present together,
   or the request gets transport `invalid_params`. The vault accepts every carried
   GitHub vocabulary version until it is explicitly withdrawn. The action and digest
   must match exactly in a carried version, and `kind` must belong to that same
   version's definition. A v1 digest does not cover pre-reads added in v1.1. Any
   mismatch gets `action_digest_unsupported`/`permanent`.

#### Grant and scope checks

The vault ignores `policy_version` whether omitted or supplied as an integer. It
never falls back to historic signed policy.

After the common checks (role, exact caller grant and service, action pair shape,
then the carried vocabulary), the vault checks in order:

1. If both `action` and `action_digest` are absent, return
   `action_required`/`permanent`.
2. Check for an in-effect fleet grant. The vault takes the App id and holder
   from the bot credential named by `identity`, not from the caller. A bot with
   no recorded holder cannot match. It constructs the exact row key
   `agent:<holder>|bot:github_app:<app id>|repository:github:<owner>/<name>`,
   lowercasing `resource` for the repository part. A grant must cover that row
    key and the requested action with the exact `definition_digest`. A row's
    actions are the union of its explicit pairs and its resolved group members.
    A cancellation naming an action id removes all pairs with that id on the
    targeted row of that grant; suspending a pair removes only that exact pair.
    A [fallback action](#fallback-kind) also needs every other read action on the row.
   The effective set considers only the current fleet and applies removals,
   replacement, expiry, holder and vocabulary checks, and local removals.
   Any one qualifying grant suffices even if another grant shares the row key.
   A paused fleet has no in-effect grants: return `grant_paused`/`transient`
   only if ignoring the pause alone would allow the request. Otherwise a
   non-match returns `grant_not_in_effect`/`permanent`, even while paused.
   On a computer that was [removed from the account](#a-computer-that-was-removed-from-the-account)
   no grant is in effect: the answer is `grant_not_in_effect`/`permanent`, also while paused.
3. Check the scope. It contains exactly `[request.resource]` and the request
   kind's `credential.github_permissions` from the newest release rule set used to
   build a carried vocabulary version. Other repositories or actions in the grant
   cannot widen the scope. The App credential must still be usable. No GitHub
   call occurs before these local checks pass. If the kind has no GitHub
   permission scope to mint, the vault returns `policy_token_scope_unavailable`
   without `reason` or `missing`.

#### Replies and token handoff

Success is `{token, expires_at_ms, repositories, permissions, mode}`. `token`
is a GitHub installation bearer token, `expires_at_ms` is a Unix timestamp in
milliseconds, `repositories` is the sorted lowercase selected set, and `permissions`
is the requested kind’s release-rule map. The vault checks the exchange reply
against the requested repositories and permissions;
unrequested `metadata: read` is allowed and omitted from the returned map. The
token does not enforce the kind's individual request matcher; the caller does.
The vault never falls back to a broad token.

Token storage is in memory only. Requests with the same credential identity,
incarnation (a random value the vault assigns each time a credential is created, so a
deleted and re-created credential with the same id is a different one), record
version, sealed-record digest, repository set and permissions can share one mint
and can reuse the result until five minutes before expiry.
The shared mint has 30 seconds for installation discovery and token exchange
together. It returns `github_unavailable` if the deadline passes.
No writer transaction is held during the GitHub call. Before handing out any
token, the writer transaction rechecks the role, the caller’s exact grant, the
fleet grant and scope, credential row and token expiry. The handoff commit decides
whether to release the token. A signed or local grant removal or a fleet pause
that commits before handoff and makes the request ineligible prevents both
release and caching of the candidate. A removal committed after handoff does
not affect that reply. A candidate whose scope no longer matches is not
released. The handoff records the caller's first use of the credential, the
same scoped first-use row a `credential.get_scoped` read writes. Cached tokens go
through the same checks. The write fails if this vault process no longer holds the
store's single-writer lock (the lease that keeps the daemon and an offline `ck auth`
from writing at once).
If the active row was replaced or changed during mint, the vault retries with
the new row once; an unusable row or a failed authorization is not retried.

| Class | Code | Meaning |
|---|---|---|
| `permanent` | `not_found` | Caller, role, caller grant, or service refused |
| `permanent` | `action_digest_unsupported` | No carried vocabulary version has the action with that exact definition digest and the requested kind in its definition |
| `permanent` | `action_required` | `grants` mode requires both action fields, but neither was supplied |
| `permanent` | `grant_not_in_effect` | No matching fleet grant would authorize this request, even ignoring pause |
| `transient` | `grant_paused` | The current fleet is paused and a grant would otherwise authorize this request |
| `permanent` | `not_installed` | No local App credential |
| `auth_required` | `needs_reauth` | Credential needs reauthentication or is retired |
| `permanent` | `corrupt` | Credential is corrupt or its material cannot be decoded |
| `transient` | `vault_locked` | Credential was sealed under a different master key |
| `permanent` | `installation_unusable` | App material or the installation does not support the mint |
| `permanent` | `installation_suspended` | GitHub marks the installation as suspended |
| `permanent` | `policy_token_scope_unavailable` | The kind has no permission scope, the prepared scope no longer matches, or GitHub refused the scope; a 422 exchange refusal with readable installation permissions adds `reason` (and `missing` for `permission_not_granted`) |
| `permanent` | `policy_token_scope_mismatch` | The GitHub reply does not confirm the exact scope |
| `transient` | `github_unavailable` | GitHub is unavailable, the reply is unusable or expired, or the row changed again |
| `transient` | `store_error` | A store check or release commit failed |

`mode` is `"grants"`. It appears in `result` on success and in `result.error`
for application refusals after entering the preparation or handoff transaction,
except `not_found` and `grant_revocations_pending`. Transport errors omit it.
No refusal returns a token, the caller’s action digest, or a provider response
body. An unreadable credential is not quarantined, and mint failures do not
change its state.

#### Scope-unavailable `reason` and `missing`

Only after GitHub answers the narrowed token exchange with **422** does
`policy_token_scope_unavailable` add `reason`, and optionally `missing`. Both
optional members are omitted on every other refusal of this code. The two forms
are:

```json
{"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants","reason":"repository_not_accessible"}
{"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants","reason":"permission_not_granted","missing":["actions:write"]}
```

(These two objects are the `result.error` member of a `Response` frame body.)

- `reason` is decided by comparing the requested permissions with the
  `permissions` object of the installation that this mint's installation
  discovery just read. No extra request to GitHub is made and no wait is added.
  GitHub's `message`, `errors` and every other reply field never decide `reason`
  and never reach the refusal or a log.
- Permission levels rank `read` < `write` < `admin`: `write` includes `read`, and
  `admin` includes both. The installation holds a requested permission when its
  level ranks at or above the requested level.
- `permission_not_granted` carries `missing`: every requested permission the
  installation does not hold at the requested level or above, formatted as
  `<permission>:<read|write|admin>` with the **requested** level, sorted as
  strings. Only permission names from the requested scope (the vault's embedded
  GitHub vocabulary) appear in `missing`, never names from GitHub's reply.
  `missing` never appears without `permission_not_granted`.
- `repository_not_accessible` has no `missing` member: the installation holds
  every requested permission at or above the requested level, and GitHub still
  answered 422.
- Neither member is present (today's plain form) when the installation's
  `permissions` is missing or unreadable (not an object whose values are all
  `read`, `write` or `admin`), or when `policy_token_scope_unavailable` comes from
  another cause: the kind needs no permission, the scope changed between asking
  and answering, a local scope-shape check refused, or GitHub did not answer the
  exchange with 422 (`403`, `5xx` and transport failures give `github_unavailable`
  and never a `reason`).
- What is granted does not change. A mint's refusal is shared by every caller
  waiting on the same mint, and each receives these members.
- Callers decoding this refusal pass `reason` and `missing` on and tolerate an
  unknown `reason` string. `credential.installation_repositories` and the bot
  cards (`manifest.propose_groups`) keep their answers unchanged.

See the pinned [policy-token-mode-v1 samples](../crates/credentials-module/tests/vectors/policy-token-mode-v1/)
for grants-based mints and refusals. Its `grants_scope_unavailable` case keeps the
old plain form from before `reason` and `missing` existed and is superseded for
that fixture; current replies and plain-form cases are recorded in
[policy-token-scope-reason-v1](../crates/credentials-module/tests/vectors/policy-token-scope-reason-v1/).

### GitHub App presence

`github_app.present` is a Query for `reserved:plexus` only. It accepts the
closed request `{"app_id":"20"}`: a positive GitHub App id in canonical decimal
string form. The result is `{"present":true}` only if exactly one active,
installed, vault-attested `github_app:` row here has that id. Unpublished,
inactive, and unattested rows do not count. This checks the local vault only;
it does not mint a token or require a policy or token grant.

Other callers receive the uniform `result.error` with `not_found` and
`permanent`, even for malformed parameters. For `reserved:plexus`, malformed
parameters return the `invalid_params` transport error and a failed store
read returns `result.error` with `store_error` and `transient`. See the
[recorded request and reply samples](../crates/credentials-module/tests/fixtures/github-app-present-v1/).

### GitHub App installation repositories

`credential.installation_repositories` is a Query advertised by the
`installation-repositories/v1` capability. It takes the closed request
`{"credential_id":"github_app:example-app"}`. Only attested `reserved:aft` and
`reserved:plexus` callers with a persisted exact `policy_token` grant on that
GitHub App credential may use it on a Single or Home vault, or a vault that
has completed the secrets switch to fleet mode. A `read` grant
does not suffice and is not required. No signed policy, binding, or approval
is required: the listing is used to discover repositories before binding.

Success is `{repository_selection, total_count, repositories}`.
`repository_selection` is GitHub's `"all"` or `"selected"`; `total_count` is the
number of returned repositories. Each entry is exactly `{full_name, private, archived}`:
GitHub's `owner/name` string and two booleans, both as GitHub reports them.
`archived` is `true` for a repository GitHub has made read-only; the listing includes
those, so a caller that must skip them filters on it. If GitHub omits either boolean or
sends another type, the whole listing is `github_unavailable`. The
[recorded requests and replies](../crates/credentials-module/tests/fixtures/installation-repositories-v1.1/README.md)
hold both values. Replies from vaults released before `archived` was added omit it. The vault uses an internal
installation token requested with only `metadata: read` and no repository list.
It fetches pages of 100 even for `"all"` installations, with a cap of 1,000
repositories (inclusive) and ten pages. GitHub may omit selection on a page;
when present, it must agree with installation discovery. The vault returns
the complete listing or an error, never a partial list. No token or key leaves
the vault; the reply contains neither token expiry nor permissions.

The vault rechecks the grant and credential before returning a successful
listing. It records the first successful use of `policy_token` for the caller
and credential as a scoped auth event, without appending an audit row per call.

| Class | Code | Meaning |
|---|---|---|
| `permanent` | `too_many` | The first page reports more than 1,000 repositories; no further pages are fetched |
| `transient` | `listing_changed` | Page counts or selection disagree, a repository name repeats (ignoring case), a page exceeds 100 entries, or the collected count does not match the reported count |

The other application refusals use the class and shape in
[Policy-narrowed GitHub token](#policy-narrowed-github-token): `not_found`
(caller, role, grant, or ID outside `github_app:*`); `not_installed` (missing
or pending row after the exact grant check); `needs_reauth` (retired or needs
reauthentication); `corrupt`; `vault_locked`; `installation_unusable` (wrong
credential kind, unusable App material, or no matching installation);
`installation_suspended`; `store_error`; and `github_unavailable` (transport
or upstream failure, malformed reply including unknown selection, changed
record, or timeout). GitHub mint 401 and 404 are transient and do not latch
`needs_reauth`; this Query does not change credential state. A malformed
request from an admitted caller on a serving vault is a transport
`invalid_params` error.

General signing still refuses payloads beginning with `ck-agent-policy/v1`
and a zero byte, even for an otherwise unrestricted key.

### Rule sets, kinds and actions

A GitHub rule set has `rule_set: "github"`, an integer `revision`, `source`,
`extractor: "github-rest-graphql/v1"`, `hosts`, `redirect_hosts`, `kinds` and
`actions`. All members are required. The `revision` is the version of the shipped
rule set, not the version of the policy that contains it. `source` is an object
containing `release` (1–64 ASCII characters from `[a-z0-9._-]`) and `sha256`
(64 lowercase hex digits).
The vault embeds the rule-set releases from `crates/credentials-core/policy-defaults/`
at build time. Their identity is the SHA-256 of the canonical JSON bytes with the
`source` member omitted.

| Revision | Release | Artifact | SHA-256 | Kinds |
|---|---|---|---|---|
| 12 (selectable, not the default) | `cortexkit-defaults-2026.12.9` | `github-2026.12.9.json` | `62114b1435fa24708e223bb64a667f42c04462ae7f66eb2435ca0aead90addd3` | 72 |
| 13 (selectable, not the default) | `cortexkit-defaults-2026.12.10` | `github-2026.12.10.json` | `50a15d2c8c5dd69195a4ef77b9c0a13cf5504cbbc9d848c41c573f9be15ee018` | 76 |
| 14 (selectable, not the default) | `cortexkit-defaults-2026.12.11` | `github-2026.12.11.json` | `710dacd0b7ba8bc6d085a419fbf9209f0bd15bc8173098b2e6b49992a39eb248` | 79 |
| 11 (selectable, not the default) | `cortexkit-defaults-2026.12.8` | `github-2026.12.8.json` | `8a8681529f846c5ef3a88c03c56d792602d08f2ed6c8620a7b99d750169d5a42` | 66 |
| 10 (selectable, not the default) | `cortexkit-defaults-2026.12.7` | `github-2026.12.7.json` | `9bb8e59cbcee26734a9b9250f9596fed5d3371543931b03edede0e513912797b` | 60 |
| 9 (current default) | `cortexkit-defaults-2026.12.6` | `github-2026.12.6.json` | `6b1ba314fcf5b03beba7d5f3bda7f9b90b200b0e1970138335b844658e6df515` | 59 |
| 8 (still accepted) | `cortexkit-defaults-2026.12.5` | `github-2026.12.5.json` | `19bda539ca42c57ff6cd4a342cfa3ccc7ef7fd39f70e6effb7c94fd406d9e803` | 58 |
| 7 (still accepted) | `cortexkit-defaults-2026.12.4` | `github-2026.12.4.json` | `c991bf642ae9751ccbfef499d6d4fee7fc9931cb28565308d5228b2151f22c21` | 56 |
| 6 (still accepted) | `cortexkit-defaults-2026.12.3` | `github-2026.12.3.json` | `f3dcb21a72dbdbc6b83c2a64d13baf765cb213a7ccb6fce48546690ac11d05eb` | 52 |
| 5 (still accepted) | `cortexkit-defaults-2026.12.2` | `github-2026.12.2.json` | `7b24b175b7bbbafcb0617d8900dae12c479463ce753138037b2c28d321547fb8` | 51 |
| 4 (still accepted) | `cortexkit-defaults-2026.12` | `github-2026.12.json` | `291a831d53979fc1f30956618d922753d197f4c7be2367ab8ab53ed1b1eb9162` | 45 |
| 3 (still accepted) | `cortexkit-defaults-2026.11.3` | `github-2026.11.3.json` | `e7676294619e771cce4a16b2abcf22d0309fa11f05473e42c90b8a9304c2ba5f` | 45 |
| 2 (still accepted) | `cortexkit-defaults-2026.11.2` | `github-2026.11.2.json` | `c67bdaaeec7e2c86d3672afc1e7056b0dffecb3b37e9ab17b36414640d1599db` | 45 |
| 1 (still accepted) | `cortexkit-defaults-2026.11` | `github-2026.11.json` | `aca7b285dce9d1ebff602aae291d0205779a932fc47cf2afd380b3ee5d91f1a7` | 39 |

Release `cortexkit-defaults-2026.11.2` adds six repository reads: issue timelines,
commit check runs and status, matching Git refs, Actions runs, and Actions run jobs.
`github.repo.get` still matches only the repository root, and the action list is
unchanged. Release `cortexkit-defaults-2026.11.3` adds `pull_requests: write` to
`add_reaction` and `pull_requests: read` to `github.issue.get` because those issue
endpoints also accept pull request numbers. Release `cortexkit-defaults-2026.12`
adds `contents: read` to `create_pull_request`, `edit_pull_request`,
`create_pull_request_stack`, and `add_to_pull_request_stack` because GitHub checks
whether the app token can read the refs on private repositories. Release
`cortexkit-defaults-2026.12.2` adds six repository reads with `actions: read`:
jobs for a run attempt, the repository's runs, artifacts for a run, the repository's
workflows, a workflow by ID or filename, and runs for a workflow. Release
`cortexkit-defaults-2026.12.3` adds `github.pull_request.files`, a read of
`GET /repos/{owner}/{repo}/pulls/{number}/files` with optional `page` and
`per_page` parameters. It grants `pull_requests: read` and `contents: read`
because the response can include file patches. Release
`cortexkit-defaults-2026.12.4` adds repository reads for Actions cache lists and
usage, issue events, and pull request commits, so bots no longer need a broad
token for those reads. It also makes `page` and `per_page` optional on issue
comment lists, so `gh --paginate` can start without a `page` parameter. Release
`cortexkit-defaults-2026.12.5` adds `github.commit.get`, a read of
`GET /repos/{owner}/{repo}/commits/{name}`, and `github.workflow_file.get`, a
read of `GET /repos/{owner}/{repo}/contents/.github/workflows/{name}`. Both
grant only `contents: read`, and they are the last bot reads that still needed
a broad token. Release `cortexkit-defaults-2026.12.6` adds
`github.pull_request.review_comments`, a read of
`GET /repos/{owner}/{repo}/pulls/{number}/comments` with optional `direction`,
`page`, `per_page`, `since`, and `sort` parameters. It grants only
`pull_requests: read`: listing a PR's review comments was the one bot read a day
that still needed a broad token. Release `cortexkit-defaults-2026.12.7` adds
`github.repo.read_other`, a [fallback kind](#fallback-kind) for
`GET /repos/{owner}/{repo}/{path*}` with any query, because every new read path had
needed its own kind and a newly signed policy. It grants `actions`, `checks`,
`contents`, `issues`, `metadata`, `pull_requests` and `statuses` at `read`. It is
not the default yet, because policy readers that do not know the `fallback` member
refuse the whole policy. Release `cortexkit-defaults-2026.12.8` keeps every kind
of 2026.12.7 unchanged and adds six `denied` kinds (`github.denied.secrets`,
`github.denied.security_findings`, `github.denied.access`, `github.denied.hooks`,
`github.denied.runners` and `github.denied.traffic`) whose REST `GET` paths name
secret, scanning, access, hook, runner and traffic reads inside the repository,
with no `query` member so the query does not matter. It adds no action. It is
selectable but not the default. Like every other kind whose path the fallback
fits, these six must stay present and unchanged while a policy keeps the
fallback kind (`NarrowedUnderFallback`), so the fallback cannot serve them.
Release `cortexkit-defaults-2026.12.9` keeps every kind of 2026.12.8 unchanged
and adds six REST `POST` kinds with only `actions: write`: cancel and force-cancel
a run, repeat a run, repeat its failed jobs, repeat one job, and dispatch a
workflow. [GitHub vocabulary v1.5](../test-vectors/github-vocabulary-v1.5/README.md)
defines the new actions and their groups without changing Read, Change or Send.
Release `cortexkit-defaults-2026.12.10` adds two reads and two writes for
deleting harmful discussion and review comments from strangers. Only the new
`github.group.delete_comments` group contains the two actions. The five earlier
groups keep their digests. [GitHub vocabulary v1.6](../test-vectors/github-vocabulary-v1.6/README.md)
defines the request paths and required permissions.
Release `cortexkit-defaults-2026.12.11` adds one repository label list and two
GraphQL mutations for [GitHub vocabulary v1.7](../test-vectors/github-vocabulary-v1.7/README.md).
Only `github.group.label_issues` includes `issue_label`. The six earlier groups
keep their digests. Both existing REST label writes still require `own_issue`.
Policies that cite an earlier release are still checked against its unchanged rules.

Narrowing may remove kinds or actions, change an approval from
`none` to `once`, remove permission entries or lower their level (`admin` → `write`
→ `read`), or remove request alternatives. Other changes are refused as narrowing.
Narrowing may remove the fallback kind, but it may not add the `fallback` member to
a kind or remove it from one. While a policy keeps the fallback kind, every kind of
the release with the same method and host and a path the fallback also fits must be
present and unchanged; otherwise the signer refuses it as `NarrowedUnderFallback`.
Without this rule, a read the owner removed or set to `once` could still be sent
through the fallback. To narrow one of those reads, remove the fallback kind too.

`hosts` and `redirect_hosts` are sorted, unique and disjoint arrays of exact lowercase
DNS names. Each has at least two labels, each of 1–63 ASCII lowercase letters, digits
or hyphens, with no leading or trailing hyphen. A host is at most 253 bytes. Ports,
wildcards and IP literals are refused. Redirect hosts are for GET requests only and
never receive a credential.

A kind has the required members `kind` (a unique non-empty name), `class`, `approval`,
`identity`, `credential`, `ownership`, `requests` and `consent`. It may also have
`fallback`, whose only legal value is `true`. A kind without the member is an
ordinary kind.

- `class` is `read`, `speech`, `operator` or `denied`. `approval` is `none` or
  `once`; `operator` requires `once`. A `denied` kind only names a refusal, so it
  has null `credential`, `ownership` and `consent`. Its `requests` is either
  empty or a non-empty list of REST `GET` alternatives without `body` that name
  refused requests.
- `identity` is `agent` or `anonymous`. Anonymous non-denied kinds are public reads
  and have no credential. `credential` is null or `{ "github_permissions": {...} }`.
  The map must have 1–64 entries; permission names match `[a-z][a-z0-9_]{0,63}`
  and levels are `read`, `write` or `admin`.
- `ownership` is null or `{ "check": "<name>", "reads": ["<kind>", ...] }`.
  Each pre-read names a `read` kind in this rule set and uses that kind's token.
  In order, there is one pre-read for `own_comment`, `own_issue`, `own_pull_request`,
  `own_pull_requests`, `own_stack_pull_requests` or `thread_in_repository`, and two
  for `own_last_comment`, `own_thread_pull_request`, `strangers_comment` or
  `issue_in_repository`. `strangers_comment` checks the exact comment, then its
  author's permission in the same repository. `issue_in_repository` requires
  the numbered issue (not a pull request) and the existing labels in the bound
  repository. Service Connections uses only node IDs from those replies in its
  fixed mutations, never IDs or a GraphQL document supplied by the caller.
  The vault checks grant
  membership, not whether the caller made the reads. Other checks are refused.
- `consent` is null unless `approval` is `once`. A non-null value is
  `{ "fields": ["<name>", ...] }`. The kind must declare each name as a path
  parameter or a required, optional or fixed body field. The approval prompt uses
  its own labels; the policy cannot supply the text displayed next to a value.
- `requests` holds the request alternatives for one kind. A non-denied kind must
  have at least one. An entry has exactly one member: `rest` or `graphql`.

An action is `{ "action": "<name>", "legs": [{ "kind": "<name>" }, ...] }`.
Each action name is non-empty and unique. Legs run in array order. A leg may include
`"optional": true`; omission means false. Every leg must name an existing,
non-denied kind. At least one leg is required. An action derives its class (the
highest of `read` < `speech` < `operator`) and approval (the stricter of `none` and
`once`) from all its legs, including optional ones. These values are not stored on
the action.

### Fallback kind

A kind with `"fallback": true` takes a request only when no ordinary kind fits it. A
rule set has at most one. It must have class `read`, approval `none`, null `ownership`
and `consent`, and a credential whose permissions are all `read`. Its `requests` holds
exactly one entry: a REST `GET` at `api.github.com` without `body`, whose path starts
with `/repos/{owner}/{repo}/` and ends in a tail parameter.

The caller matches the outgoing request to a kind and must refuse requests that
match the method, host and path of a denied kind, whatever the query is. The
vault checks the requested kind and the exact action definition. An action whose
definition contains a fallback kind is in effect on a row only while every other
action with effect `read` in the same vocabulary version is in effect on that row.
The vault takes the union of all grants for the row key, after cancellations,
suspensions, expiry and removals. If one read is removed, the fallback action goes
with it, so `permissions.list` doesn't show it and
[`credential.policy_token`](#policy-narrowed-github-token) answers
`grant_not_in_effect`. The remaining reads are unaffected. If several carried
versions have the same fallback action and digest, all reads of at least one of
them are enough, so a later version that names one more read does not withdraw the
fallback from existing grants. This rule does not change the answer reported for a signed grant record.

### REST and GraphQL request alternatives

A `rest` object has `method` (an HTTP token, matched exactly), `host` (one of
`hosts`) and `path`, with optional `body` and `query` constraint objects. Paths start
with `/`. Literal template segments are in decoded form, matched byte for byte and
case-sensitively. For an incoming path, split on `/` and percent-decode each segment
exactly once as UTF-8. Empty segments, `.` and `..`, `/` or backslash within a
segment (even if encoded), and ASCII control characters are refused. A decoded `%`
is literal, not another escape. Braces in a template delimit typed segments.

| Segment | Decoded values |
|---|---|
| `{owner}` | `[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?`, optionally followed by `_[A-Za-z0-9]{1,16}` |
| `{repo}` | 1–100 ASCII characters from `[A-Za-z0-9._-]`, except `.` and `..` |
| `{number}` | Positive decimal with no leading zero, at most 2,147,483,647 |
| `{id}` | Positive decimal with no leading zero, at most 9,007,199,254,740,991 |
| `{sha}` | Exactly 40 or 64 lowercase hexadecimal digits |
| `{name}` | 1–255 UTF-8 bytes of one normalized segment |
| `{param*}` | One or more `name` segments, at most 1,024 bytes joined by `/` |

A tail is allowed once, at the end only. Its parameter name matches
`[a-z][a-z0-9_]{0,31}`. The names `owner` and `repo` may each appear at most
once, including as a tail parameter. A typed `{owner}` without a typed `{repo}`
is allowed only in an anonymous read. REST templates
that can match `/graphql` at `api.github.com` are refused.

For a REST kind whose path has no `{owner}/{repo}` pair, the resource comes only
from the partner call. The token is still narrowed to the single bound repository
named in that call. The v1 HTTP broker cannot infer a repository for such requests
and does not broker them. A caller that already knows the bound repository can
invoke the kind by name, as it does for the GitHub search kinds.

`body` and `query` use the same object shape. Every member is optional:

| Member | Meaning | Default |
|---|---|---|
| `required` | List of names that must appear | `[]` |
| `optional` | List of names that may appear | `[]` |
| `fixed` | Object mapping names that must appear to their only allowed values | `{}` |
| `forbidden` | List of names that must not appear | `[]` |
| `additional` | `deny` rejects every unlisted name; `allow` permits names not listed as forbidden | `"deny"` |

The four name groups are disjoint and contain no duplicates. The `fixed` values for
`query` must be strings. Those for `body` are strings, booleans, null or exact
integers. A read or denied kind with no `query` permits any query parameters; all other kinds with
no `query` permit none. Query names are percent-decoded once and repeated names
count once for name matching. A kind with no `body` does not inspect the body.
A `body` constraint requires an uncompressed `application/json` object, at most
1 MiB, with constraints applied to its top-level members. A non-read kind cannot
set `body.additional` to `allow`.

A `graphql` object has `operation` (`query` or `mutation`), `fields` (a non-empty
array of unique GraphQL root field names), and optional `arguments` (an object
mapping dotted argument paths to predicates). The request is a `POST` to
`api.github.com/graphql` with a JSON object containing a `query` string of at most
256 KiB, optional object `variables` and optional `operationName`. No batching or
subscriptions. When there is more than one operation the name must select exactly
one. The enforcer expands root fragments, resolves aliases, rejects root directives
and matches the exact set of root field names. It evaluates arguments from literals
or supplied variables and follows dotted paths into input objects. The only
predicates are:

- `repository_in_scope`, on the root `repository` field: lowercased `owner` and
  `name` must name a bound repository.
- `node_in_scope`, on an ID argument: the `node_repository` pre-read must resolve
  the node to a bound repository; any failure rejects the match.

When any alternative uses `node_in_scope`, the rule set must contain
`node_repository`. Wherever present, that kind must have class `read`, approval
`none`, identity `agent`, null ownership and consent, and exactly one alternative,
`{"graphql":{"operation":"query","fields":["node"]}}`, with no argument
predicates. Its permission map is exactly `metadata: read`, `issues: read` and
`pull_requests: read`. It is the only kind allowed a token scoped to the binding's
whole repository list, so the enforcer can query `repository { nameWithOwner }`
before it knows the repository.

The signer refuses overlap between distinct kinds, except between the
[fallback kind](#fallback-kind) and an ordinary kind. REST alternatives overlap when
their methods and hosts agree, there is a normalized path both templates can match,
and no body or query constraint makes the pair disjoint. Path overlap compares
literal equality, whether a literal satisfies a type, or whether two types share a
possible segment, including the tail's segment and total length limits. A required
or fixed name that the other constraint does not permit, or different fixed values
for the same name, makes constraints disjoint. For example, a kind forbidding
`state` is disjoint from one fixing `state` to `"closed"`. GraphQL alternatives
from distinct kinds overlap when their operation and exact root field sets agree,
unless their kinds are equivalent for that request. Equivalent kinds must both
be class `read`, approval `none`, and have null ownership. Their identities,
credentials and argument predicates must be identical. Argument predicates do
not otherwise make alternatives disjoint. If no ordinary kind matches, the enforcer
tries the fallback kind, if the policy has one. No match, or multiple matches among
ordinary kinds that are not equivalent, is a denial at enforcement time. Equivalent matches do not
change the partner call's resource rules for a named kind.

#### Secrets switch admin operations

`ck auth secret switch dry-run`, `status` and `start` correspond to
`admin.secret_switch_dry_run`, `admin.secret_switch_status` and
`admin.secret_switch_start`. They move this vault's secret permissions from
forwarding (`forwarded`) to device-signed fleet records (`fleet`). A vault that
has no old permission to lose makes this move by itself; see
[Automatic secrets switch](#automatic-secrets-switch) below. These are
not consumer route methods. All require master-key admission (Gate 2); none
widens access, so none asks for a separate approval.

| Operation (`v: 2`) | Parameters besides `v` | Result |
|---|---|---|
| `admin.secret_switch_dry_run` | `confirmed_readers` (array of reader ids, required, may be empty) | Dry-run report; no writes |
| `admin.secret_switch_status` | None | `{mode, catch_up, card, peers}` |
| `admin.secret_switch_start` | `confirmed_readers` | `{switched, run_id, role, permissions, card, retired, consumed_requests, card_filing}` |

The bodies are closed: an unknown member, a missing `confirmed_readers` or a
non-array value fails to decode. A reader id the vault does not list refuses
`invalid_params/permanent` before any check runs. The listed readers, which the
vault cannot observe and the operator confirms, are `cingulate-grant-0.4.0`,
`secret-vocabulary-v1`, `automations-flow-install-grants`,
`phone-consent-key-signing`, `desktop-consent-key-signing`,
`phone-secret-home-mode` and `desktop-secret-home-mode`.

`dry_run` and `start` need the running vault: offline they refuse
`federation_requires_daemon`. All the modules that one of them asks share ten seconds; a
module that has not answered by then counts as one that can't be read, and `start` begins
nothing any more. Both first run the readiness checks, in this
order; the first one that fails names the refusal:

| Code | Detail in the dry run | Condition |
|---|---|---|
| `store_error` | | This vault's state, secret-home role or bot permission mode cannot be read |
| `remote_setup_incomplete` | | The secret-home setting names another vault but this vault's self id is unset |
| `home_not_switched` | `home_member` | On a vault that does not hold the secrets, the holder's last verified sync key entry does not state `secrets_mode: "fleet"` (absent, `forwarded`, not exactly one bound stream, or a sync status older than five minutes) |
| `secrets_sync_disabled` | | The applied `secrets_sync` setting is off |
| `approvals_capability_missing` | `capability` | Approvals does not declare `flow-install-grants/v1`, `grant-card-alternatives/v1`, `grant-card-batch/v1`, `secret-use-envelope/v1`, `secret-use-statement-fleet/v1` or `consent-app-features/v1` (the first missing one is named) |
| `sender_capability_missing` | `module`, `capability` | A module that sends secret calls for a Fonso does not declare `secret-use-fleet/v1`, so it could not wait for a card the vault files itself: `aft` (Code Tools), which must be installed, then `cerebellum` (Browser and Computer Use), if the catalog lists it (the first missing one is named). An installed module that is stopped or disabled counts by what it declared last. While the catalog says that it is not complete, a `cerebellum` it does not list counts as missing. An unreadable catalog names `aft` |
| `apps_unreadable` | | Approvals did not answer `consent.app_features` (below), or this build cannot read the answer |
| `apps_not_seen` | | No app that answers this person's cards has looked at them in the last 30 days |
| `apps_feature_missing` | `kind`, `feature`, `name` (when known) | An app lacks a feature that the vault's new cards need, so Approvals would hide them from it. `kind` is `desktop`, `phone`, `other_computer` or `unknown`; the first app and its first missing feature are named. `name` is the name of the paired device it runs on, 1 to 40 characters |
| `fleet_delivery_not_ready` | `computer` (member id or `null`) | Connected Devices cannot be read (`null`), or has never reported the current fleet's records caught up to this vault (this computer's id), so an answered card could not arrive |
| `sync_not_live` | `computer` | The first lists between this vault and a paired one have not both arrived, something waits to be published to it, or it has a sync condition or unresolved conflict |
| `readers_unconfirmed` | `readers` (ids, in list order) | A listed reader is missing from `confirmed_readers` |

For the `apps_*` codes the vault calls Approvals on the route its cards are filed on:
`consent.app_features {features: ["grant-card", "grant-card-secrets",
"grant-card-alternatives", "secret-use-envelope"]}`. The answer is
`{apps: [{kind, lacks, name?}]}` with one entry for each app that looked at cards in the last
30 days, and in `lacks` the features it does not have. Members the vault does not know
are ignored, and an app of an unknown kind counts as an app. Approvals 0.78.0 is the
first version that answers, and 0.86.0 the first that names a paired device. A name that
can't be shown is ignored.

Then both read the live agent heads from Agents and Projects
(`agent.fleet_identity`) and inventory this vault's legacy grants with the
same mapping. Their own refusals:

| Code | Class | Condition |
|---|---|---|
| `already_switched` | permanent | The mode is already `fleet` |
| `machine_id_unavailable` | permanent | This computer has no fleet machine id |
| `agent_heads_unavailable` | transient | Agents and Projects cannot list the live heads |
| `batch_too_large` | permanent | More than 32 permissions map (`mappable=<n>`) |
| `no_current_fleet` | permanent | Permissions map but there is no current fleet, or this computer was [removed from the account](#a-computer-that-was-removed-from-the-account) |
| `inventory_changed` | permanent | Between preparation and commit a grant, role, fleet or prepared record changed (`grant_ids=<ids>` or `role_changed`) |

The dry run never refuses a check: it returns `ready`, `switched`,
`catch_up` (`null` unless switched), `holder` (true on the vault holding
the secrets, `null` when the checks did not pass), `refusal` (`null` or
`{code, ...detail}`, the first refusal a start would answer with),
`peers` (`[{member_id, mode}]` with `mode` `fleet`, `forwarded` or
`unknown`), `readers` (`[{id, sentence, confirmed}]`), `role` (`single`,
`home` or `remote`), `permissions` and `card`. `permissions` lists each
qualifying grant as `{table, grant_id, holder, subject, destination, methods,
mapped}` plus `display_name` when mapped or `reason` when not; `card` is
`{kind, records, deadline_ms, rows}` with `kind` `none`, `single` or `batch`
and `rows` the mapped grant ids. Both are `null` when the inventory could not
be read. It reads the inventory in a transaction it never commits, so it
prepares, records and discards nothing.

`start` answers a refusal with the route's `admin_refused` Error and a
`<code>/<class>` message. The readiness refusals are `permanent`, except
`apps_unreadable` and `apps_not_seen`, which are `transient`, with
`remedy_member=<id>` for `home_not_switched`, `fleet_delivery_not_ready` and
`sync_not_live` when a computer is named, `capability=<id>` for
`approvals_capability_missing`, `module=<id> capability=<id>` for
`sender_capability_missing`, `kind=<kind> feature=<name>` and, when known, ` name=<device name>` at the
end for `apps_feature_missing` and `readers=<id>,...` for
`readers_unconfirmed`. A refused start leaves no switch run open and nothing
prepared. On success one transaction has written mode `fleet`, retired every
legacy grant row except connection items (`retired` lists the ids per table)
and consumed every request filed while forwarding (`consumed_requests`). The
re-approval card is filed afterwards by the Approvals pass
(`card_filing: "approvals_feed"`), which `start` wakes but does not wait for.
Each record on it, on a single or a batch card, has `decision:"keep_existing"`,
because it asks to keep a permission that the vault granted before the switch.
A second `start` refuses `already_switched`.

`status` reads only the store and also runs offline under the lease. `mode` is
`forwarded` or `fleet`; `catch_up` is `forwarded`, `pending` or `complete`;
`card` is `null` or `{run_id, state, card_id, deadline_ms, batch}` for the
latest committed run's card, with `state` one of `unfiled`, `attempted`,
`filed`, `answered`, `declined`, `expired` or `failed`; `peers` lists every
vault the sync binding view lists, with the mode its last verified key entry
states, or `unknown`.

Each vault states its mode in its own signed sync key entry, as
`secrets_mode: "forwarded"` before its switch commits and `"fleet"` after. The
sync writer publishes the changed entry once, on the same connection, when the
switch commits.

##### Automatic secrets switch

Every vault begins in `forwarded` mode. The running vault moves itself to `fleet`,
without a command and without a card, when all of these are true:

1. It has no old permission that the switch would take away: no permanent and no
   unended temporary agent permission (`secret_grants`), no automation permission for
   a secret (`secret_flow_grants`) and none for a saved key (`flow_entry_grants`).
   Connection items do not count, because the switch leaves them in use.
2. No run of `admin.secret_switch_start` is open.
3. No secret request can still be answered: every request in
   `secret_pending_requests` and `flow_entry_requests` is answered or has reached its
   `request_expires_at_ms`.
4. The vault has a named current fleet, and Connected Devices has sent
   `fleet.records_caught_up` for that fleet at least once. The command does not need a
   named fleet when there is no permission to put on a card; the automatic move does.
5. Every readiness check in the table above passes, except `readers_unconfirmed`.
   Nobody confirms the readers: every app version that a customer can install reads
   the new forms. On a vault whose secrets are held by another vault, that vault must
   state `fleet` first.

The conditions are checked again in the one transaction that prepares and commits the
switch, so a permission approved or a request filed in the meantime stops the move. The
commit is the one `start` makes: afterwards `status` reports `mode: "fleet"` with
`card: null`, the key entry states `fleet`, and the vault asks for a new
`fleet.records_caught_up` at once. An old permission that has already ended is retired
with the commit.

If a condition is not met, nothing changes and nothing is reported as a fault. When a
readiness check fails, the vault logs its refusal once, and again only when it changes;
`ck auth secret switch status` says it in words while the vault runs. Both also apply while
the vault waits for something that ends without help (a temporary permission, an open
request, an unfinished switch, the group's name or records): the vault then makes the
readiness checks every five minutes, and `status` names what must end first and what is
still missing after it. The vault
looks again after each write to its store, when the last open request or temporary
permission ends, and every five minutes. A new vault and a vault from an older version
follow the same rule. A vault with a lasting old permission stays in `forwarded` until
somebody runs `start`. The mode never goes back, and a restored vault keeps the mode in
its backup.

| Audit operation | What the row records |
|---|---|
| `secret_permission_switch` | The switch was started by `operator` or `automatic`. |

### Inspecting a stored policy root

The master-key operation `admin.policy_root_show {v:1}` returns
`{credential_id, key_id, public_key_hex, fingerprint}` without a write. It refuses
`policy_root_absent`/`permanent` if there is no usable configured root. The public
key is 64 lowercase hex characters. The key id is the first eight bytes of the SHA-256
of the raw public key, in lowercase hex; the fingerprint is the first 16 bytes of the same
digest in eight space-separated groups of four lowercase hex characters.

The `signing:policy-root:` namespace and the legacy `signing:gh-manifest-root:1`
do not admit exact `Sign` grants, and `credential.sign` refuses them by handle
and by grant. Public-key reads still use `Read` authorization.
Incoming transfers to either root id shape refuse `policy_root_protected` at
delivery and acceptance. Store creation, replacement, invalidation and removal
refuse the same permanent code for the reserved namespace and for the legacy id
when it is the configured root.

These `admin_op` operations use the master-key challenge and MAC above. They
use `v: 1` and create a Fonso’s GitHub App or manage its webhook relay:

| Operation | Parameters besides `v` | Result |
|---|---|---|
| `admin.github_app_manifest_prepare` | `agent` | `{status: "absent", default_permissions, default_events}`, with `replaces` if the new App takes the place of another (below), or `{status: "pending" \| "installed", slug}` |
| `admin.github_app_relay_slot_open` | None | `{slot, webhook_url, expires_at}` |
| `admin.github_app_create_approve` | `agent` | `{approval_id}`: 32 lowercase hex characters, or `null` if no check is needed (below) |
| `admin.github_app_create_complete` | `code`, `agent`, optional `slot`, optional `approval_id` | `{outcome: "created", slug, app_id, install_url, policy_token_granted: true}` or a result with a failure outcome (below) |
| `admin.github_app_install_check` | `agent` | `{status: "pending" \| "retry"}` or `{status: "installed", identity_error}` |
| `admin.github_app_relay_retry` | `slug` | `{slug}` |
| `admin.github_app_webhook_rotate` | `slug` | `{slug, repeated_put}` |

The running vault repeats the install check by itself for each App that waits for its
installation: every minute in the first hour after the creation, every ten minutes in the
first day, every hour in the first week, and once at each start. At each start it also asks
Agents and Projects about each App that is installed already, and records the identity if the
Fonso has none. It records the same
`github_app.installed` audit row, with the actor `vault`, and the same identity. A caller
doesn't have to keep asking.

Prepare writes nothing. It refuses `agent_invalid` unless `agent` is `agent_`
followed by 8 or 16 lowercase hexadecimal digits, and `policy_unavailable` if it
cannot load the embedded vocabulary. For a Fonso without an App, it also refuses
`machine_id_missing` if this computer has no machine id, and `fleet_unnamed` if the
vault knows no current fleet. It takes the highest permission level for each key
from the embedded vocabulary’s kinds. The CLI checks that the Fonso is live before
using its display name or the operator’s `--name` override. Prepare’s `installed` state indicates
the App is already visible to consumers, not a fresh check of GitHub.

For a Fonso without an App here, the running vault also reads the Fonso's GitHub
identity in Agents and Projects, so that a refusal comes before anything is made at
GitHub. If there is none, the reply is as above. If it names another App, the reply adds
`replaces`, the slug of that App as Agents and Projects states it, but only if the Fonso
lives on this computer, this vault holds no record of that App, and Agents and Projects
advertises `agent-github-identity-cas/v1`. A Fonso lives here if `agent.where` answers a
fresh and known `held_here` without a move, or `unclaimed` at epoch 0, which is the answer
of a computer that does not share its Fonsos. Otherwise prepare refuses:

| Code | Class | Condition |
|---|---|---|
| `github_app_agent_exists` | permanent | A record of the named App is still in this vault, in any state, or in a remote record |
| `github_identity_conflict` | permanent | The identity is a `user_token`; a person set it and the vault never replaces it |
| `agent_held_elsewhere` | permanent | The Fonso lives on another computer or in an archive |
| `invalid_state` | permanent | The Fonso is moving |
| `agent_residence_unknown` | transient | Where the Fonso lives is not known or not confirmed yet |
| `identity_replace_unsupported` | permanent | Agents and Projects lacks the capability |
| `gone` | permanent | Agents and Projects knows no live Fonso with this id |
| `caller_forbidden` | permanent | Agents and Projects did not allow the read |
| `identity_unavailable` | transient | Agents and Projects or the daemon did not answer in time |

**Ask before GitHub.** GitHub makes the App as soon as the person confirms its form, so
send `admin.github_app_create_approve` first, before the slot and the browser. At
`terminal_widening: "approve"` the vault asks for the check that create complete needs,
with the same sentence, `Create a GitHub App for <agent>`. The op itself changes nothing
and is never a widening. Its refusals are `agent_invalid` and the approval codes of every
widening change. `admin.approval_preview` of this op says whether the vault will ask.

```json
{"result":{"approval_id":"00112233445566778899aabbccddeeff"}}
```

If the safety level needs no check, nothing is asked or kept:

```json
{"result":{"approval_id":null}}
```

Send the id in `approval_id` of `admin.github_app_create_complete`; leave the member out
for `null`. The vault then asks nobody again. It keeps the yes in memory only, for this
Fonso, this operation and the `ck auth` admin route. The yes serves one completion, lasts
at most 3,600,000 ms and ends at a restart. A newer one replaces the older one of the same
Fonso. A completion whose id is unknown, used, expired or for another Fonso isn't refused
for that: the vault asks as if there were no id. Send the id only in the signed
body, and never log it. An older vault answers this op with an unknown-variant refusal;
go on without an id, and it asks at create complete.

Slot open requires the serving daemon, which makes the relay request after
admin admission. It only confirms a `201` reply that supplies a valid slot,
the exact webhook URL for that slot, and an expiry. Its refusals use the
`admin_refused` message shape `<code>/<class>: <why>`:

| Code | Class | Condition |
|---|---|---|
| `relay_unavailable_for_account` | permanent | No machine key, or the relay returns `401`, `403` or `404` |
| `relay_slot_limit` | permanent | The relay returns `409` |
| `relay_unavailable` | transient | Token mint, transport, deadline, redirect, `429` or server failure |
| `relay_request_refused` | permanent | Other client errors |
| `relay_reply_invalid` | permanent | Unexpected success status or invalid slot reply |
| `audit_write_failed` | permanent | The relay opened a slot but recording the audit row failed; the unused slot expires |

Manifest preparation, relay slot opening, create complete, install check,
relay retry and webhook rotation serve on Single and Home vaults and on any
vault that has completed the secrets switch to fleet mode. These operations
use the authenticated `admin_op` route and the master-key challenge and MAC
described above. Create complete requires the serving daemon. It validates
the Fonso id and optional
relay slot and checks that the Fonso has no App before POSTing the manifest code
to GitHub's conversion endpoint. The code is 1–128 ASCII letters, digits,
underscores or hyphens. A conversion reply over 64 KiB is not accepted. The reply
must contain a positive integer `id`, a valid App `slug`, a usable RSA App PEM,
and a non-empty `client_id`. A non-empty `webhook_secret` is required if a slot
was supplied; otherwise it is ignored. No private material or manifest code is
returned. `app_id` is a canonical decimal string.

The App record and an exact `policy_token` grant for principal `reserved:plexus`
on the new credential id commit in one store transaction, using the same audited
grant writer as `admin.grant_create_v2`. An existing identical grant is left
unchanged. `policy_token_granted: true` confirms that the grant is present; this
result field also appears on a `relay_registration_failed` result because that App and
its grant remain saved. A failed App transaction writes neither the record nor
the grant.

The following failures return `admin_refused`:

| Code | Class | Condition |
|---|---|---|
| `agent_invalid` | permanent | Fonso id is not in registry form |
| `invalid_params` | permanent | Malformed code or relay slot; reported inside the `admin_refused` transport Error |
| `github_app_agent_exists` | permanent | The Fonso already has an App before conversion |
| `invalid_state` | permanent | The Fonso's GitHub App data is frozen for the named move |
| `agent_held_elsewhere` | permanent | The Fonso's App data was released; create or bind its GitHub App on its current computer, or restore the archive first |
| `relay_unavailable` | transient | The precheck could not finish; no conversion was attempted |
| `github_app_code_invalid` | permanent | GitHub returned a client error other than a rate limit |
| `github_app_conversion_unknown` | permanent | GitHub conversion was not confirmed, including `429` and `403` with `Retry-After` or `X-RateLimit-Remaining: 0`. Check GitHub before deleting the App. Do not reuse the code. |

After a success HTTP status from GitHub, a failure returns a normal response
frame so the caller can distinguish whether the App was saved:

| Outcome | Fields besides `outcome` | `cause` |
|---|---|---|
| `github_app_unsaved` | `cause`, optional validated `slug` and `app_id` | `reply_invalid`, `busy` (App lock deadline), `github_app_exists` (App or companion id already exists locally or remotely), `github_app_agent_exists` (Fonso already claimed at commit), or `store_failed` |
| `relay_registration_failed` | `slug`, `app_id`, `install_url`, `policy_token_granted`, `cause` | `relay_unavailable` (mint, deadline, transport, redirect, `429` or server failure), `relay_unavailable_for_account` (missing machine key, `401` or `403`), `relay_slot_expired` (`404`), `relay_app_mismatch` (`409`), `relay_request_refused` (other client error), or `relay_reply_invalid` (unexpected or oversized success reply) |

Once GitHub returns the key, a daemon that acquires the App lock finishes the
store write even if the App lock's deadline passes. With a slot, it keeps the lock through the
initial relay `PUT`. Only a `200` reply within the 8 KiB reply limit confirms
registration. A failed `PUT` does not roll back the App. Only the cause
`relay_unavailable` offers a same-slot retry.

A newly saved App is absent from consumer `credential.list_scoped`,
`auth.watch_scoped`, `credential.get_scoped`, `credential.status`,
`credential.policy_token` and connector inventory until GitHub confirms its
installation. A token request does not put an unpublished App in `needs_reauth`.
Operator `admin.status` shows the record with `waiting_for_install: true` on its
inventory entry; other entries omit the member.

Install check requires the serving daemon and the authenticated operator route.
It completes the already approved creation without prompting for another desktop
approval. It uses the App JWT to read GitHub's installations once, without
minting an installation token. `pending` means no installation was found;
`retry` means the check could not finish. A mismatched slug refuses
`github_app_install_mismatch`. Confirmation publishes the App and writes one
`github_app.installed` audit entry in the same commit. Scoped watchers see it
as a new record under their existing grants.

Once installed, the daemon records the identity in Agents and Projects, unless
the exact identity is already there. If another App's identity is there, the daemon
checks the conditions of prepare again and sends the write with `replace_app_id`, the
id of the App it just read, so a change in between refuses `github_identity_conflict`.
`identity_error` is null on success or one
of `gone`, `github_identity_conflict`, `caller_forbidden`, `identity_unavailable`,
`github_app_agent_exists`, `agent_held_elsewhere`, `invalid_state`,
`agent_residence_unknown`, `identity_replace_unsupported`,
`bot_user_unavailable`, or `multiple_installations`. An identity failure does not
undo publication. Install check is safe to repeat and never creates another App.

After `admin.remove` of an App with a recorded Fonso has committed, the running vault
clears the Fonso's identity in Agents and Projects: `github_identity: null` with
`expected_app_id`, the id of the removed App. It does so only if the Fonso lives on this
computer and the capability is advertised. The removal's reply does not wait for this and
does not report it. A release by a move deletes the App without clearing its identity.

The webhook secret is held only by the vault, in `opaque:github-app-webhook:<slug>`.
Scoped reads, signing, handle use and attempts to grant access to that id resolve
as `not_found`. Operator operations on the companion and incoming transfers to
that id refuse `github_app_companion_protected` (permanent). Invalidating the
App preserves its attestation and claim on the Fonso. Replacing it clears the App's
attestation and slot; removing it also frees the slug. Either write deletes the
companion in the same transaction if the outgoing App was attested and had a
relay slot. A hand-added App has no managed companion to delete.
During a prepared move, App replacement, removal, invalidation, logout,
reactivation, rotation and explicit binding changes refuse `invalid_state`
and name the cut. Existing policy tokens can still be minted. After release,
explicit creation or binding for that Fonso refuses `agent_held_elsewhere`
until a move back or restore activates here.

Retry and rotation require the serving daemon. They check the App's state and
run under the `github_app:<slug>` lock, using the App id and slot recorded at
creation. An invalid slug refuses `invalid_params`; a missing row refuses
`not_found`; an inactive row refuses `github_app_inactive`; an App without a
vault attestation or slot refuses `github_app_no_relay`. Retry refuses
`github_app_rotation_pending` when a rotation is in progress. These permanent
refusals make no outbound call.

Retry repeats only the same-slot `PUT` with the current secret. Retry and
rotation use the relay `PUT` refusals listed under `relay_registration_failed`
as `<code>/<class>: <why>` messages in `admin_refused` errors. Only
`relay_unavailable` is transient. If a confirmed retry cannot be audited it
refuses `audit_write_failed` (permanent); a rerun sends the same `PUT`.

Rotation first stores a candidate, confirms it with the relay (only a `200`
`PUT` confirms), then updates GitHub's hook config with an App JWT. The GitHub
`PATCH` response must have a success status and be no larger than 8 KiB. Only
then does the candidate become current. A confirmation write, GitHub update,
or final store failure returns `github_app_hook_update_failed` (transient). A
rerun resumes the same candidate, skipping `PUT` if its confirmation was
already saved. The boolean `repeated_put` is true when this run re-sent a
pending secret that an earlier run may already have sent. Each committed
rotation step records a keyed digest in its audit row. Relay-token mints do not
write an `account_token` audit row.

#### Moving a Fonso's GitHub App

The vault advertises `agent-data/v1` and serves all ten operations on its
`agent-data` internal bulk service. Only a daemon-attested, unscoped
`reserved:entorhinal` route is admitted. Requests, `result` replies, ERROR
frames, state transitions and whole-request idempotency follow
`cortexkit-role-agent-data` 0.5.1. The vault is a required participant; it
handles `agent` refs in store `github-app` (sync class `agent`), supports
archive release, and does not accept carried streams. A Fonso with no
App produces no stream. A creation, pending installation or staged webhook
rotation makes the Fonso busy.

`prepare` freezes the Fonso and admits the `reserved:claustrum` stream to
Backup and Restore. Its `sessionRef` uses `cortexkit-role-llm-runner` 0.10.48's
shared `session_ref(&SessionIdentity { … })` helper, with runner `claustrum`,
harness `agent`, and session `<agent_id>:<source cutId>`. For a regular move,
the source cut is `cutId`. `export` confirms coverage to the cut.
The format `claustrum-agent/1` starts with `ck-claustrum-agent/1` and a line
feed, followed by one canonical JSON envelope. The fleet epoch seals the App
record and its webhook companion, if any, in vault domain
`ck-claustrum-agent-move/v1`. The authenticated context includes the original
cut, Fonso, credential id and App id. Module `fleet.epoch_open` cannot open it.

The destination checks the cut digest and stages the App under its own vault
master key. It reserves the Fonso and any staged App slug until activation or
abort. Creating even an unrelated App can be deferred while a slug is reserved:
GitHub reveals the new App's slug only after consuming the one-use code.
Only activation makes the App, companion and exact Plexus
`policy_token` grant live, together. A move carrying an App can import only on
a vault that can [mint bot tokens locally](#policy-narrowed-github-token): a
standalone vault, the computer that serves forwarded secret requests, or any
vault whose secret permission mode is `fleet`. Otherwise import refuses `participant_failed`
with reason `bot_tokens_not_served_here` before the claim changes. A move with
no App is unaffected. A missing epoch refuses `unavailable` on a move. A
restore from an archive derives the stream's `sessionRef` from `sourceCutId`
but sends the restore's current `cutId` on `session.read`.

For cut-bound reads, a transport failure or a door refusal of `unavailable`,
`cut_import_pending`, `cut_not_published` or `lease_unavailable` returns
retryable `cut_not_ready`. A caller must bound its retries: an unknown cut may
never be published.
Only `cut_item_missing` confirms absence of the optional App stream identified
by the request's computed `sessionRef`. All other door refusals, including
`cut_takeover_closed` and unfamiliar codes in well-formed error bodies, are
terminal. On `import`, `cut_digest_mismatch`, `verify_failed` and malformed
bytes in a decoded success reply return `digest_mismatch`. Other terminal
refusals return `participant_failed` with a fixed reason that does not copy
door messages or details. Import stages nothing if a read fails. On `diverged`,
terminal read failures mark only the affected refs `unknown`; other refs are
compared and returned in request order. An unsupported App format still returns
`incompatible_version` on either operation.

If the archived epoch is unavailable, import succeeds with
`dropped: {"fleet_key_unavailable": 1}`; that Fonso restores without its App.
Divergence compares App id and key digest, not vault-local row metadata. The
role accepts `sourceCutId` only on archive `import`, `activate` and `abort`,
not on `diverged`. An archive `diverged` request therefore cannot identify the
original cut's vault stream. When the door confirms the computed stream is
absent, `diverged` reports `advanced` if a local App exists and `at_cut`
otherwise. Import still checks for conflicts with the archived App before
staging it.

`release` on the source removes the App and companion, revokes their grants
and drops cached policy tokens. Its durable tombstone returns `enforced: true`
even for a Fonso that had no App. This move does not sync the records outside
the session door or forward policy-token mints to another computer. See the
[recorded participant samples](../crates/credentials-module/tests/fixtures/claustrum-agent-move-v1/).

A vault restored from a backup made during a move has that move open again,
though Agents and Projects may no longer drive it. At each start the vault
therefore asks `entorhinal` about every move that was already open in its store
(steps `preparing`, `prepared`, `exported` and `imported`). A move that begins
later is never asked about. The questions are `agent.move_status {cut_id}`, then,
if that refuses `unknown_move`, `agent.archive_status {cut_id}` on the source or
`agent.restore_status {cut_id}` on the receiver, and if that refuses
`unknown_cut`, `agent.where {agent_id}` for each Fonso of the move. The second
question is needed because `agent.move_status` also refuses `unknown_move` for an
archive or a restore that is still running. An App becomes live only where the
Fonso certainly lives now, because it can have moved on since the backup. So
`agent.where` is also asked when the move is `aborted` on the source, when it is
`done` or `taken_over` on the receiver, and when the restore is `done` or the
archive or restore `failed`.

| Answer | Source | Receiver |
|---|---|---|
| The move is `aborted` | abort if the Fonso certainly lives here | abort |
| The move is `released` or `taken_over` on the source, or the archive is `done` | nothing | |
| The move is `done` or `taken_over` on the receiver, or the restore is `done` | | activate if the Fonso certainly lives here, abort if it certainly lives elsewhere or is archived |
| The move, archive or restore is still running | nothing | nothing |
| Unknown to all three, and the Fonso certainly lives here | abort | activate |
| Unknown to all three, and the Fonso certainly lives elsewhere or is archived | nothing | abort |
| The archive or restore `failed` | abort if the Fonso certainly lives here | abort if it certainly lives elsewhere or is archived |
| Anything else | nothing | nothing |

"Certainly" means `known: true`, `stale: false` and no `moving` member, with the
same result for every Fonso of the move. Aborting and activating are the
participant's own `abort` and `activate`, with the same checks, audit rows and
saved reply, so a later call by `entorhinal` for the same cut gets the usual
answer to a repeated call. If `entorhinal` finishes the move first, its result
stands. After no answer, a passing failure or a `stale` reply, the vault asks
again after 10 seconds and then with doubling pauses of up to 5 minutes. It asks
about all other moves again only at its next start.

## 18. Fleet epoch operations

These fourteen management operations use the attested caller identity, never a
caller name from parameters or a credential grant:

| Caller | Admitted operations |
|---|---|
| `reserved:entorhinal` | All operations below |
| `reserved:prefrontal` | `fleet.epoch_seal`, `fleet.epoch_open`, `fleet.epoch_seal_batch`, `fleet.epoch_open_batch` only |
| `reserved:magic-context` | `fleet.epoch_seal`, `fleet.epoch_open`, `fleet.epoch_seal_batch`, `fleet.epoch_open_batch` only |
| `reserved:callosum` | `fleet.list` only; can read the fleet list but cannot seal or open epoch data |
| Every other caller, including `reserved:prefrontal-core` | None |

An unadmitted caller receives exactly
`{"error":{"code":"not_found","class":"permanent"}}`, even for malformed
parameters. Admission is method-specific and precedes parameter decoding.
The four seal/open operations, `fleet.epoch_status` and `fleet.list` are queries;
the other eight operations mutate state. Epoch secrets never leave the vault in
plaintext.
Self below means the vault's local fleet-member identity.

All objects below reject unknown fields. Epochs are JSON integers in
`1..=4294967295`. Bytes are canonical unpadded base64url. `mint_id` is exactly 16
bytes (22 characters). Member ids are `fed-computer:<32 lowercase hex>`.
Malformed values and decoded byte-cap overflows use the existing `invalid_params`
error frame, not the domain-refusal body. Member-count overflow uses the domain
refusal stated below, not `invalid_params`.

| Operation | Parameters | Successful body |
|---|---|---|
| `fleet.epoch_seal` | `{aad, plaintext}` | `{epoch, nonce, ciphertext}` |
| `fleet.epoch_open` | `{epoch, nonce, ciphertext, aad, fleet?}` | `{plaintext}` |
| `fleet.epoch_seal_batch` | `{items:[{aad, plaintext},...]}` | `{items:[{epoch, nonce, ciphertext},...]}` |
| `fleet.epoch_open_batch` | `{items:[{epoch, nonce, ciphertext, aad},...], fleet?}` | `{items:[{plaintext}\|{error:{code,class}},...]}` |
| `fleet.epoch_status` | `{fleet?}` | `{current, held, pending, sealing_blocked_by}` |
| `fleet.epoch_mint` | `{members:[member_id,...], excluded?:[member_id,...]}` | `{epoch, mint_id, wraps:[{member_id, wrap},...]}` |
| `fleet.epoch_commit` | `{epoch, mint_id}` | `{epoch, state:"current"}` |
| `fleet.epoch_discard` | `{epoch, mint_id}` | `{epoch, state:"discarded"}` |
| `fleet.epoch_import` | `{wrap, fleet?}` | `{epochs:[epoch,...], already_held}` |
| `fleet.epoch_wrap_for` | `{member_id}` | `{wrap}` |
| `fleet.name_current` | `{fleet}` | `{fleet, named}` |
| `fleet.list` | `{}` | `{current, fleets:[{fleet, current_epoch, epochs:[epoch,...]},...]}` |
| `fleet.adopt` | `{fleet}` | `{fleet, adopted}` |
| `fleet.drop` | `{fleet}` | `{fleet, dropped}` |

A fleet id is opaque text matching `^[0-9a-f]{32,64}$`. A malformed id, an
explicit `fleet: null`, or a missing required `fleet` is `invalid_params`.
Only Entorhinal may pass `fleet` on open or open batch; it is `invalid_params`
for Prefrontal and Magic Context. A batch takes one top-level selector for all
items; an item-level `fleet` is `invalid_params` for the whole call. Seal, seal
batch, mint, commit, discard and wrap-for always use the current fleet and
refuse a `fleet` member with `invalid_params`.

The current fleet always exists, even when unnamed or empty. A held fleet is a
non-current fleet with at least one epoch or removal row. The vault holds at
most two fleets: the current fleet plus one held fleet. The 256-epoch cap applies
per fleet. For status, open and open batch, an omitted `fleet` or the current id
selects the current fleet. A valid held id selects the held fleet. An unknown
id is `fleet_not_held` for the whole call, not a batch item result. A default
open never tries the held fleet's keys.

`name_current` names the unnamed fleet, moving its epochs and removals to that
id, with `named: true`. Repeating the current name returns `named: false`
without a write. Trying to rename a named fleet or use a held fleet's id
refuses `fleet_name_conflict`.

`list` returns the current fleet first, even if it is empty, then the held fleet
if any. All reply fields are required; only `current`, `fleet` and
`current_epoch` may be null. `current` and `fleet` are null for the unnamed
fleet. `epochs` lists non-pending epochs in ascending order, so an empty
fleet has `current_epoch: null` and `epochs: []`.

`adopt` checks, in order, that the current fleet is named (`fleet_unnamed`),
that the target is not already current (otherwise `adopted: false`, no write),
that the target is held (`fleet_not_held`), and that the current fleet has no
pending mint (`fleet_epoch_pending`). The held fleet must have a current epoch
that lists Self and none of that fleet's removed members; otherwise, including
when Self is unset, it refuses `fleet_members_mismatch`. On success
`adopted: true` makes the target current. The old fleet remains held only if it
has epoch or removal rows. In the same transaction the vault writes down the permissions
that were in effect here, for [one card that asks to keep them](#keeping-permissions-after-a-join).
If it can't write them down, the call refuses `store_error` and nothing changes.

`drop` deletes all epoch and removal rows for the held fleet, but keeps removal
receipts, and replies `dropped: true`. It refuses the current fleet with
`fleet_is_current`. An unknown id returns `dropped: false` without a write.
Naming, adopting and dropping each commit the change and one audit row together.

`seal` uses XChaCha20-Poly1305 under the current epoch with a random 24-byte nonce.
`aad` is required but may be empty; it and `plaintext` each decode to at most 1 MiB.
AEAD associated data is RFC 8785 JSON
`{"aad":<caller aad base64url>,"epoch":e,"v":<caller domain>}`. The vault
chooses the domain solely from the attested caller:

| Caller | Domain (`v`) |
|---|---|
| `reserved:entorhinal` | `ck-fleet-epoch-aad/v1` (unchanged bytes) |
| `reserved:prefrontal` | `ck-fleet-epoch-aad/prefrontal/v1` |
| `reserved:magic-context` | `ck-fleet-epoch-aad/magic-context/v1` |

There is no domain parameter. Under the same epoch key, nonce, ciphertext and
caller aad, opening in a different caller's domain refuses `fleet_epoch_open_failed`.
`open` accepts any retained epoch (current or retired) in the selected fleet,
a 24-byte nonce, ciphertext of 16 through 1 MiB + 16 bytes, and at most 1 MiB of
aad. If the selected fleet has no row for the requested epoch or holds it only
as pending, opening refuses
`fleet_epoch_unavailable` (transient). For a held epoch, a bad tag, wrong aad or
different caller's domain refuses `fleet_epoch_open_failed` (permanent).
Pending epochs are never used to seal, open or export history.

#### Keeping permissions after a join

A lasting permission is signed for the fleet it was given in, so after `fleet.adopt` none
of this computer's permissions counts. The vault asks once, by itself, to keep them.

**What is on the list.** Exactly what is in effect on this computer when `fleet.adopt`
commits: for bots, what `bot_grants.active` shows, with the actions that still count; for
keys, what a release would find. A kind that the vault doesn't hold in fleet records then
(bots in `policy` mode or on a vault that doesn't hold the secrets, secret permissions in
`forwarded` mode) isn't written down. `fleet.name_current` is not a join: permissions move
to the named fleet and nothing is asked. The bots' own open cards are withdrawn at the join,
because their records name the former fleet.

**When.** After `fleet.records_caught_up` for the new fleet has ended its pause. Until then
the vault asks Connected Devices with `callosum.fleet_resync {}` every 60 seconds.

**What gets on the card.** The vault looks at each row of the list again. It leaves off, for
good, what has ended since: a permission removed on this computer or by its automation, a
Fonso that Agents and Projects doesn't list as live, an App or key that is gone or has been
replaced, a repository that the new fleet gave to another Fonso, what the new fleet already
allows, and what a person has said no to: a repository on the bot's declined list, or a key
that the same Fonso asked for after the join. A permission that ends within 24 hours of the
filing is left off too and is asked for at its next use, because Approvals refuses a whole
card as soon as one permission on it has ended.

**The card.** An ordinary grant card with `decision:"keep_existing"`: `grant.records` for
two or more records, or one record alone. Every record names the new fleet and only this
computer, also if the old one listed several, and keeps the end the permission had. Bots
come first, together in one record (one more for each different end). Each key has one
record for each holder. A card has at most 32 records and 64 rows, the limits of Approvals;
the rest goes on the next card after the first is answered. It is filed only if Approvals
provides `grant-payload-v2/v1`, `grant-card-alternatives/v1` and `grant-card-batch/v1`.
Without them the vault tries again every minute, and single cards work as usual.

A login's permission that covered [signing in](#signing-in-with-a-saved-login) is asked for with
that again if Approvals and the person's apps can show it, which the vault checks when it makes
the card. If not, the card asks only to keep the use of the login. A permission for the use
alone stays that. When a Fonso holds both kinds for one login, the one that lasts longest is
asked for, and between two that last equally long the one that covers signing in. One card can
have both kinds, each for another login.

**One card for each permission.** While the card is open, and after a yes until the signed
record has arrived, `manifest.propose_bindings` answers
`pending` with this card's ids for a bot on it, and `secret.use` answers
`approval_required` with this card's `request_id` for a Fonso and key on it. Between the join
and the end of the pause, a bot on the list gets `pending` with `card_id: null`. Cards that
asked singly in the meantime are withdrawn when this card is made. If something on the open
card ends, the vault withdraws the card and files a new one for the rest.

**The answer.** A yes counts when the signed records arrive. A no puts the repositories on
the bots' declined lists, except those that a [`manifest.propose_bindings`](#one-card-for-each-bot)
list of their bot has left out since the card was made; a key is asked for at its next use.
Without an answer, or if Approvals refuses the card, a new card follows an hour later at the
earliest.

**How long the vault asks.** For 14 days from the moment when Approvals took the first card of
this join. Then the list is deleted. Until that moment the list waits, however long it takes:
while the new fleet's records or removals are still on their way, while the computer is out of
the person's account, and while Approvals is absent or takes no card. If the computer is no
longer in the joined fleet, the 14 days count from the join.

**Joining again.** If the computer goes back to the former fleet, its permissions count
again and the card is withdrawn; a late yes gets `keep_existing_not_covered`. On a join of a
third fleet before the answer, the unanswered rows stay on the list, together with what is in
effect in the second one, and the time to ask begins anew.

**On a removed computer.** While a computer is
[removed from the account](#a-computer-that-was-removed-from-the-account), the vault makes no such card
and takes back an open one. The list stays as it is, so that the card can follow when the
computer is back, except that 14 days which have already begun go on. If the computer joins another fleet while it is still removed, it belongs to
another account now. The list is then empty, also of rows from earlier joins, and nobody is
asked to keep the former owner's permissions.

See the [recorded samples](../crates/credentials-module/tests/fixtures/join-keep-permissions-v1/).

Both batch operations require 1 through 256 items. Each item obeys the single
operation's closed grammar (without `fleet`) and decoded field caps. The sum of
decoded aad plus plaintext bytes (seal batch), or aad plus ciphertext bytes (open batch,
including authentication tags but excluding nonces), must be at most 8 MiB.
Any malformed item, unknown field or limit violation refuses the whole call with
the existing `invalid_params` error frame before any store access. Results preserve
input order. The same caller-domain rule applies to every item in a batch.

`seal_batch` uses one store read and the same usable current epoch for every item,
with a separate fresh random 24-byte nonce per item. A missing usable epoch, pending
removal or store failure refuses the whole call with the same body as single seal;
no items are returned. `open_batch` returns a plaintext or the single open's exact
error code and class for each item. If the selected fleet has no epoch rows, each
item returns `fleet_epoch_unavailable`. An unset self member ID still refuses the
whole call with `fleet_epoch_unavailable`. A failed store read or a store error
after processing has begun also refuses the whole call, never a partial list.
Single and batch seal/open write no audit rows.

`status` returns `current: int|null`, ascending `held` including current,
`pending: {epoch,mint_id}|null`, and ascending unique `sealing_blocked_by` member
ids (empty when current is null). A lost mint response is recovered by reading
status after restart, discarding its pending mint, then minting again.

`mint` defines the live set as Self plus every currently paired fleet peer,
minus permanently removed members. `excluded` is optional and defaults to an
empty array. Each exclusion must be a live peer other than Self. `members` must
contain Self and equal the live set minus `excluded`. Duplicate or malformed ids
in either list are `invalid_params`; an ineligible exclusion or an unequal member
set refuses `fleet_members_mismatch`.

The new pending epoch is one above the highest held epoch, or 1. It returns a
rotation wrap for each member other than Self. Excluded peers receive no wrap
and do not appear in the stored or wrapped holder lists. Once the epoch is
committed, an excluded peer can receive it via `wrap_for` under the normal join
rules. An existing pending epoch refuses `fleet_epoch_pending`. The vault
refuses `fleet_epoch_capacity` for more than 64 exclusions (before peer lookup),
more than 64 live or supplied members, or 256 held epochs. The live-member cap
applies before exclusions are subtracted.

`commit` matches both epoch and mint id. It makes that pending row current and
retires the previous current, but refuses `fleet_members_mismatch` if its holders
lack the current Self or contain a removed member. An already committed matching
mint remains an idempotent success, including after retirement. `discard` deletes
only a matching pending row and records its mint id and epoch; an exact repeat
is an idempotent success. Other commit/discard mismatches refuse
`fleet_epoch_not_pending`. Delayed retries cannot act on a later mint of the same
number.

`wrap_for` exports every retained non-pending epoch of the current fleet in a
join wrap to a currently paired fleet peer other than Self that has not been
removed. An invalid recipient refuses `fleet_members_mismatch`. The operation
adds the recipient to each exported holder set and
always writes one audit row, including retries. Holder sets never shrink. Adding
a 65th holder to any retained epoch refuses `fleet_epoch_capacity` without writes.

A wrap is exactly
`{"ct":<base64url>,"enc":<base64url>,"from":<member_id>,"to":<member_id>,"v":"ck-fleet-epoch-wrap/v1"}`.
`enc` is 32 bytes; `ct` is at most 1 MiB + 16 bytes. HPKE auth mode uses
DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, empty HPKE aad,
and RFC 8785 info `{"from":..,"to":..,"v":"ck-fleet-epoch-wrap/v1"}`. Only the
paired sender's vault-held wrap key authenticates it. The canonical plaintext,
at most 1 MiB, is
`{"keys":[{"epoch":k,"key":<32 bytes base64url>,"members":[ids],"minter":<id>},...],"kind":"rotation"|"join","v":"ck-fleet-epoch-wrap/v1"}`.
It has 1–256 strictly increasing epochs and 1–64 sorted unique holders per key.
A rotation has one key, with minter equal to from and named among the holders.
A join carries all sender-held epochs with their stored holders plus to.

`import` with no selector or the current id imports into the current fleet.
The vault first checks the wire parameters and reads the peer view. For another
id it then checks that the current fleet is named (`fleet_unnamed`) and that
the target is held or can be created without exceeding the two-fleet cap
(`fleet_epoch_capacity` for a third fleet). These checks precede Self and
wrap authentication. The selector is not part of the wrap bytes.

`import` refuses `fleet_epoch_pending` while a mint is pending in the target
fleet. Otherwise all failed wrap conditions are the uniform `fleet_wrap_refused`:
the recipient must be Self; the authenticated sender must be a nonremoved fleet peer; all keys
must name Self; the highest key must name no removed member; rotation must be
newer than every held epoch or already held byte-identically; any already-held
join key must be byte-identical; and the resulting store must fit 256 held epochs
and 64 holders per key. Stored holders union with carried holders. Historical
join keys may name removed members. Newly stored epochs are returned ascending;
`already_held` is true exactly when no epoch is new. The highest imported epoch
becomes current only when newer than every held epoch. An import with no new key
or holder writes nothing; ciphertext randomization does not change key identity.

List, name_current, drop and status never read Self. An operation that checks Self
refuses `fleet_epoch_unavailable` if it reaches that check and Self is unset;
adopt instead refuses `fleet_members_mismatch`. Earlier refusals and no-ops take
precedence: an unknown selector on status or on either open operation, an unnamed
current fleet or a third fleet on foreign import, and the first four adopt checks
above. Seal and wrap-for also refuse `fleet_epoch_unavailable` without a current
epoch, while its holders lack Self, or while any current holder is removed.
Opening history is unaffected by removals or a changed Self. Self may change without rewriting
holder sets: recover by discarding a stale pending mint, then mint and commit for
the new Self. Retired history is exported with its stored holders plus recipient,
not with Self silently added.

Removal follows account tombstones on the existing Callosum
`paired_devices_watch`, never local unpair. Tombstones are optional for older
Callosum versions; when present they contain unique lowercase fingerprints and
nonempty opaque removal ids. Invalid snapshots record nothing. New
`(member_id, removal_id)` observations are durable and audited; replays write
nothing, and later absence never deletes a removal, not even while the roster
lists the computer. An older copy of Callosum's store can cause exactly that.

A removal ends only through the optional `returned` list of the same replies and
notices: `[{"fingerprint", "removal_id"}]`, one entry for each computer whose
removal is over because the account let it in anew and it is paired here again.
The vault ends the named removal and the older ones of that computer, by the
time at the front of `removal_id` (`<issued_at_ms>:…`; an id without it ends only
itself). It looks only at the current fleet. A newer removal that Callosum
doesn't name stays. Each ended removal writes one `fleet_removal_ended` audit
row. The named id counts as seen from then on, so an old tombstone can't remove
the computer again. A computer in both lists is removed. After that,
`wrap_for` gives the computer every retained epoch, also those that were made
while it was away.

Removals apply only within
their fleet. `fleet.drop` deletes the held fleet's removals but retains receipts,
so replay cannot restore those removals. A holder not yet aware of a
join can keep sealing until it imports the enlarged holder set or learns a
relevant removal. A computer exporting before observing a tombstone can export
the then-held keys. Within a fleet, 256 retained epochs prevent rotation and a
retained 64-holder epoch prevents further joins. `fleet.drop` drops a whole
held fleet, never individual epochs.

Domain refusals are bodies `{"error":{"code":code,"class":class}}`:

| Class | Codes |
|---|---|
| `transient` | `fleet_epoch_unavailable`, `fleet_epoch_pending`, `fleet_peer_keys_unavailable`, `store_error` |
| `permanent` | `not_found`, `fleet_members_mismatch`, `fleet_epoch_not_pending`, `fleet_epoch_open_failed`, `fleet_wrap_refused`, `fleet_epoch_capacity`, `fleet_name_conflict`, `fleet_unnamed`, `fleet_not_held`, `fleet_is_current`, `corrupt` |

A refused, malformed or duplicate-fingerprint peer read refuses
`fleet_peer_keys_unavailable` and writes nothing. Only computer entries with a
valid, non-low-order 32-byte lowercase-hex `fleet_epoch_wrap_x25519.pub` supply a
fleet peer. `corrupt` means a stored epoch envelope will not open. No error
contains epoch keys, wraps or plaintext.

At startup the vault creates missing `signing:fleet-record:1`,
`kem:fleet-epoch-wrap:1` and `kem:bus-seal:1`, each with one `fleet_key_create`
audit row; existing keys are never replaced. Private halves are never returned
by get. Fleet wrap-key public reads and held-version status/watch announcements
are restricted to `reserved:callosum`. Fleet record-key public reads admit
Callosum and Entorhinal; held-version announcements admit only Callosum.
`credential.sign` admits only `reserved:entorhinal` and signs only decoded payloads
starting with ASCII `ck-fleet-record/v1` followed by a single LF (`0x0a`), the
Agents and Projects signing prefix. Other accesses, including handles, are
`not_found`. Operator grants are required: wrap-key read to Callosum; record-key
read to Callosum and Entorhinal and sign to Entorhinal. Other grants refuse
`fleet_key_reserved`.

For every `kem:bus-seal:<n>` key, the only admitted operator grants are exact
`read` to `reserved:callosum` (public-key and held-version announcements) and
exact `open` to `reserved:ckbus` and `reserved:engram` (caller-specific domains
in §10). Other grants and handle minting refuse `fleet_key_reserved`. At runtime,
bearer handles and category grants do not authorize access, and unauthorized
calls receive `not_found`. Rotations use new numbered keys alongside existing ones.

### Fleet record signing (`fleet-record-sign/v1`)

The vault advertises `fleet-record-sign/v1` for the local query
`fleet.record_sign {record_b64url}`. Only the attested local `reserved:callosum`
principal is admitted, never a federated caller. Other callers get the usual
`not_found` before parameter decoding. The sole parameter is a string; missing,
mistyped or unknown fields fail with the `invalid_params` frame. `record_b64url`
is the bare canonical fleet record, not a signed container or signing envelope,
encoded as unpadded base64url.

Refusals are `{"error":{"code":code,"class":class}}`. While fleet adoption is
in progress, signing refuses with transient `store_error` before decoding the
record. Otherwise the vault decodes and validates the canonical record first
(`record_invalid`, permanent, on failure). On a computer that was
[removed from the account](#a-computer-that-was-removed-from-the-account) it then refuses every
kind of record with permanent `computer_removed`, before any other check below. Only `fleet-record-result/v1`,
`fleet-revoke/v1` and `fleet-deny/v1` are signable; any other decoded kind returns permanent
`record_kind_not_signable`. That includes `fleet-deny-lift/v1`: only one of the person's
devices lifts a deny. A vault that signs denies advertises `fleet-deny-sign/v1`.

For a revoke, the first failed check in this table decides the refusal:

| Check | Code | Class | Failure |
|---|---|---|---|
| 1 | `machine_id_unavailable` | `transient` | The supervisor did not supply a valid local machine id. |
| 2 | `revoke_not_addressed` | `permanent` | `computers` is neither `"fleet"` nor exactly `[this machine id]`. |
| 3 | `no_current_fleet` / `fleet_mismatch` | `permanent` | There is no named current fleet, or the record names a different fleet, respectively. |
| 4 | `issued_in_future` | `permanent` | `issued_at_ms` is more than five minutes ahead of the vault's clock. |
| 5 | `revoke_not_requested` | `permanent` | The issuer is `claustrum` and the vault asked for no such revoke: it has neither an intent with the same record id and byte-identical canonical record in state `unsent`, `accepted` or `refused`, nor an open removal of another computer's secret grant with that id and those bytes. |

The vault addresses the removal of one of its own grants to this computer. It addresses the
removal of another computer's secret grant to `"fleet"`, because Connected Devices takes a
revoke only for the fleet or for the computer it runs on; the cancelled grant lists only its
own computer, so nothing else is touched.

A deny ("Don't allow") goes through the same checks in the same order, with two codes of its own:

| Check | Code | Class | Failure |
|---|---|---|---|
| 1 | `machine_id_unavailable` | `transient` | As for a revoke. |
| 2 | `deny_not_addressed` | `permanent` | `computers` is neither `"fleet"` nor exactly `[this machine id]`. |
| 3 | `no_current_fleet` / `fleet_mismatch` | `permanent` | As for a revoke. |
| 4 | `issued_in_future` | `permanent` | `issued_at_ms` is more than five minutes ahead of the vault's clock. |
| 5 | `deny_not_requested` | `permanent` | The issuer is `claustrum`. The vault itself never denies anything, so it never asked for this record. |

The request carries no payload: the record names it by its digest, and a guard that applies the
deny checks it. The vault doesn't ask the person, because a deny only takes away.

For another issuer, there is no intent or person check: Connected Devices
admits live guard modules acting as their own issuer, and these records can
only remove access. In particular, such a revoke may be fleet-wide if it
passes the other checks. The same holds for a deny. The vault signs both over the pinned
crate's `signing_input(record, signer)`.

For a result, the existing checks after decoding still run in this order:

| Code | Class | Condition |
|---|---|---|
| `no_current_fleet` | `permanent` | The vault has no named current fleet. |
| `fleet_mismatch` | `permanent` | The record's fleet differs from the current fleet. |
| `machine_id_unavailable` | `transient` | The supervisor did not supply a valid local machine id. |
| `machine_mismatch` | `permanent` | The result names a different machine. |
| `result_not_reported` | `permanent` | A `claustrum` result does not match the vault's last report under the current fleet. |

For `guard: "claustrum"`, the vault checks under its report handoff lock that it
retained a record with the same `record_id` and `record_digest` for the current
fleet, its last report was under that fleet, and `state`, `reason` and
`superseded_by` exactly match that report. Other guards, including `subc`, do
not report through this vault, so their results need only pass the record, fleet
and machine checks. `revision` and `at_ms` are supplied by Connected Devices,
subject to the pinned crate's record validation.

On success the body is `{signer, signature_b64url}`. The vault selects its own
computer signer (`{key: "computer", box_id: <local machine id>}`), not a signer
from the request. A result binds the machine in `machine_id`; the signer is
returned for a uniform reply and is not embedded in the signed bytes. The vault
signs the canonical result bytes that the pinned crate verifies. The detached
Ed25519 signature uses unpadded base64url. This path calls the current
`signing:fleet-record:<n>` key directly. Callosum still cannot use
`credential.sign` on that key, and Entorhinal's scoped raw requests still need
the Agents and Projects prefix described above.

An unavailable signing key is `not_found`, unusable key material is `corrupt`,
and a stale master key is `vault_locked` (transient). Before signing any of the
three kinds, the vault records the current public key under the current
machine id in its append-only own-key history. If per-signature audit is
required, it then appends the `sign` audit row with actor `reserved:callosum`
and the SHA-256 of the exact signed bytes. A failed write returns transient
`store_error` and produces no signature.

`revoke_sign_checks_machine_address_fleet_time_and_intent_in_order`,
`deny_sign_checks_machine_address_fleet_time_and_issuer_in_order` and
`record_sign_commits_history_before_signing_and_never_signs_if_it_fails` in
[`record_sign_tests.rs`](../crates/credentials-core/src/fleet_record_guard/record_sign_tests.rs)
pin the checks and signature ordering. The same file's
`revoke_sign_replays_connected_devices_fleet_revoke_sign_v1` replays Connected
Devices' producer [revoke queue cases](../crates/credentials-core/tests/fixtures/callosum/fleet-revoke-sign-v1/cases.json).

Producer samples: [`crates/credentials-module/tests/fixtures/fleet-revoke-v1/`](../crates/credentials-module/tests/fixtures/fleet-revoke-v1/), regenerate with `CK_EMIT_FLEET_REVOKE_VECTORS=1 cargo test --locked -p claustrum-daemon --lib --features credentials-core/test-support fleet_revoke_producer_samples_are_pinned`.

Producer samples for denies: [`crates/credentials-module/tests/fixtures/fleet-deny-sign-v1/`](../crates/credentials-module/tests/fixtures/fleet-deny-sign-v1/), regenerate with `CK_EMIT_FLEET_DENY_VECTORS=1 cargo test --locked -p claustrum-daemon --lib --features credentials-core/test-support fleet_deny_sign_producer_samples_are_pinned`.

### This computer's desktop fleet key

Only this computer's Alfonso Desktop can call these methods. The daemon must
stamp the direct, unscoped route with `operator_app: "alfonso-desktop"`; a
request parameter cannot supply the stamp. Other routes, including `fed-app:`
from paired computers, receive `not_found` before parameter decoding.

| Method | Parameters | Successful reply |
|---|---|---|
| `fleet.desktop_key_register` | `{public_key_b64url}` | `{state:"registered"}` |
| `fleet.desktop_key_status` | `{}` | `{state:"none"}` or `{state:"registered"}` |
| `fleet.desktop_key_remove` | `{}` | `{state:"none"}` |

All three methods reject missing, mistyped or unknown fields with an
`invalid_params` frame. The key is strict unpadded base64url of an uncompressed
SEC1 P-256 or canonical RSA-2048 SPKI public key, with the same key encoding and
validation rules as [`fed-app:` registration](#secretphone_keys_register).
Unlike that registration, proof here comes from `self_app`, not from a paired
device row. The key is used for fleet records and this computer's passkey
recovery seal (§ 19d); it does not authorize `secret.*` approvals.

Register proves the SHA-256 fingerprint of the decoded key against
`self_app.approval_key_fingerprint` from a fresh Connected Devices read, without
a second prompt. A mismatch or absent `self_app` refuses `key_not_proven`
(`permanent`) without changing the held key, but the successful read still
reconciles counting keys and records removals. A failed `callosum.paired_devices_read`
or `callosum.peer_keys_read` during registration or removal of a held key refuses
`keybook_unavailable` (`transient`) without writing anything. A store failure
refuses `store_error` (`transient`).

Status reports what the vault holds, not what counts for verification. A
proven retry keeps the held registration; removing with no key does not read
the snapshots or change anything. On register or replace, and when removing a
held key, the vault reconciles both key snapshots and rechecks the locally
retained fleet grants and revokes whose answers may still change. Registration
changes are audited; a replaced or removed key that counted also enters removal
history at commit. A removed key stays in history when re-registered. It counts
again only once `self_app.fleet_since_ms` is greater than its last-seen value at
removal; grants issued before the earlier removal still cannot be newly verified.

### This computer's approval key in the vault

Some computers have no safe place for the desktop app's own approval key: Linux
without a keyring, or Windows without Windows Hello. On those, the vault makes a
P-256 key, keeps it, and signs approvals with it, each time after a person has
confirmed "Verify it's you" at this computer. The admission is that of the
desktop fleet key above: a direct, unscoped route stamped
`operator_app: "alfonso-desktop"`. Every other route receives the uniform
`not_found` before parameter decoding.

| Method | Parameters | Successful reply |
|---|---|---|
| `approver.key_status` | `{}` | `{state:"none"}` or `{state:"held", public_key_b64url}` |
| `approver.key_create` | `{}` | `{state:"held", public_key_b64url}` |
| `approver.sign` | `{input_b64url, statements_b64url, payloads_b64url?, envelope?, tap_statement_b64url?, denies?}` | `{signature_b64url}`, with `tap_statement_b64url` also `tap_signature_b64url` |
| `approver.key_delete` | `{}` | `{state:"none"}` |

`envelope` is `{envelope_b64url, statements_b64url}`, and `denies` is a list of
`{record_b64url, payload_b64url}`. Missing, mistyped or unknown
fields, base64 that isn't strict unpadded base64url, no statement, more than 32
parts (statements, and the envelope as one) and an envelope without 1 to 16
statements give an `invalid_params` frame.

**Making the key.** `approver.key_create` makes the key unless the vault has one,
registers its public half with Connected Devices
(`callosum.vault_approval_key_register`), and proves and stores it as this
computer's desktop fleet key, as `fleet.desktop_key_register` does. It answers
only after all of that, and asks nobody: the first signature asks. It registers
at every call, which repairs a try that broke off, and never makes a second key.
`approver.key_status` says `held` only while the vault can use the key and lists
it as this computer's key. If Connected Devices lists another key, the vault
stops listing its own and leaves the other one alone. The public key is the
65-byte uncompressed SEC1 point.

**Signing.** The signature is DER-encoded ECDSA over SHA-256 of `input`, the exact
bytes the desktop app would sign with a key of its own. The vault reads `input`
and the documents it names, writes the question from them, and signs those bytes
once after the answer. It accepts:

| `input` | `statements_b64url` | `payloads_b64url` | `envelope` |
|---|---|---|---|
| `fleet-signature/v1`: the `cortexkit_fleet_records` signing input of one `fleet-grant/v1` record, signer `device` with this key's fingerprint | the record's canonical bytes | its grant payload | absent |
| `signature-list/v1`: a card with 2 to 64 signed things | the card's records, in its order | one payload for each record, in the same order | the card's `ck-secret-use-envelope/v1`, if it has one |
| `fleet-signature/v1`: the signing input of one `fleet-deny-lift/v1` record, with the same signer | the lift's canonical bytes | absent; [`denies`](#taking-back-a-lasting-dont-allow) stands beside it | absent |
| `ck-secret-use-envelope/v1` | one statement for each item, in the order of the items | absent | absent |
| `ck-vault-access-envelope/v1`, `ck-vault-recovery-passkey-envelope/v1` | the one statement | absent | absent |
| `ck-tap-key/v1`: the statement about [the key for everyday permissions](#the-key-for-everyday-permissions) | the same bytes as `input` | absent | absent |

To sign a [v3 delete](#deleting-a-password-saved-on-another-computer), supply the
canonical `ck-secret-use-envelope/v1` as `input` and its single v3 statement in
`statements_b64url`. It cannot be part of a card, combined with another item or
approved with a tap. The vault validates the exact bytes before looking up the
target's display name, renders [the delete question](#confirming-a-delete-on-another-computer),
and signs those same bytes. This doesn't change which fingerprint the key can
sign for or which fingerprint a paired route accepts.

**One card, one check.** For a card with several signed things the person answers
once and the vault signs once, over the [list text](#one-signature-for-a-whole-card)
`{"digests":[…],"kind":"signature-list/v1","signer":{"fingerprint":…,"key":"device"}}`.
`digests` holds the SHA-256 of each record's exact bytes, and of the envelope's if
there is one, in lowercase hex, sorted ascending and all different. The vault
makes this text itself from the parts it was given and compares it with `input`
byte for byte. It checks an envelope in a card like one that is signed alone, and
only with the decision `allow`. A list of one is refused: one signed thing has its
own form.

Everything else is `text_not_signable`, before anybody is asked: an unknown kind,
version or member, another key's fingerprint, a digest or request id that doesn't
match, a statement of another kind of envelope, a statement the vault's own
encoder wouldn't write byte for byte, a grant end that isn't the one the chosen
duration means, an issue time more than two minutes ahead of this computer's
clock, a list that isn't exactly the sorted digests of the parts, and a name that
can't be shown as it is. One bad part refuses the whole call. If the fault is in
one record or its payload, `detail.index` is its position; if it is in the
envelope of a card, `detail.part` is `"envelope"`. `fleet-deny/v1`, `fleet-revoke/v1`,
`fleet-setting/v1` and `ck-config-consent-local/v1` are not signable.

**The question** is one line of at most 200 characters. It names who is allowed
what, where and for how long, with times in this computer's time zone. For
several permissions or requests it names the first one, or the first two of a card
if both fit, and the number of all together. When the
line is too long, the list of what an action covers gives way first, then a
destination, then a name; the action and the duration never do. A cut name or
destination includes a short code made from the full text, so that two different
ones never look the same.

A yes to a saved login that also covers [signing in](#signing-in-with-a-saved-login) names the
websites first, joined with "and": "Allow Cedar (agent …4444) to sign in to
https://login.example.com with the secret example-login until you remove it.", or "once" or
"for a day" at the end. After a join it is "Let Cedar (agent …4444) keep signing in to …".

A Fonso is shown by its name and the last four characters of its id, "Cedar
(agent …4444)", and a bot by the name the vault stores for its App. The vault
asks Agents and Projects (`agent.fleet_identity`) for the Fonso's name for at most
two seconds. It shows the whole id instead when there is no answer, when the id
isn't listed, when another Fonso has the same name and ending, or when the name
has more than 40 characters or anything but letters, digits, spaces, `-` and `_`,
or a word that could be read as part of the sentence, such as "to" or "once". A
name never changes what is signed, and a failed lookup never stops a signature.

**The answer.** The question goes to the CortexKit service with
`"answer_at":"this_computer"`, so no phone and no other computer can answer it,
and only if the service announced `operator-confirm-answer-at/v1`. The vault signs
only on a reply with `outcome:"confirmed"`, `answered_at:"this_computer"` and
`interactive:true`. Cancelling the call or closing its route withdraws the
question, and nothing is signed. Each answer allows one signature, or two when
the card came with a `tap_statement_b64url`.

**Deleting.** `approver.key_delete` destroys the key at once, without a question,
and withdraws it from Connected Devices (`callosum.vault_approval_key_remove`).
While Connected Devices can't take the withdrawal, the vault repeats it by itself.

| Code | Class | When |
|---|---|---|
| `approver_key_missing` | permanent | Signing without a registered key, or a key that the question was about went before the answer |
| `text_not_signable` | permanent | See above |
| `operator_declined` | permanent | The person said no, or said no a moment ago |
| `account_password_missing` | permanent | The person's account on this computer has no password, so "Verify it's you" can't check anything |
| `operator_presence_unavailable` | transient | No answer by a person at this computer |
| `approver_registration_refused` | permanent | Connected Devices refused the key; `detail.fingerprint` names the key it lists instead, if that is why |
| `approver_registration_unavailable` | transient | Connected Devices can't be reached or isn't ready, or this computer has no id yet |
| `store_error` | transient | The vault's store failed; nothing was signed |

The key lives in a table of its own, sealed under the master key. It isn't a
credential: no list, grant, handle, sync, transfer or export knows it, and
`credential.sign` refuses it. A master-key rotation reseals it. A restore from a
backup always drops it. Each creation, signature and deletion writes one audit
row; a signature's row holds the SHA-256 of `input`.

Producer samples:
[`approver-key-v1`](../crates/credentials-module/tests/fixtures/approver-key-v1/).

#### Taking back a lasting "Don't allow"

A lasting "Don't allow" is a `fleet-deny/v1` record. Only one of the person's own devices may
sign the `fleet-deny-lift/v1` record that ends it. `approver.sign` signs a lift with this
computer's approval key, after the same question to the person as for every other text. A vault
that can do this lists the capability `approver-sign-lift/v1`. An older one refuses the member
`denies` as `invalid_params`.

```json
{"input_b64url": "…", "statements_b64url": ["…"],
 "denies": [{"record_b64url": "…", "payload_b64url": "…"}]}
```

- `input` is the `fleet-signature/v1` input of exactly one lift, signer `device` with this
  key's fingerprint, and `statements_b64url` holds that one record. A lift has no payload, and a
  `signature-list/v1` never holds one.
- `denies` has one entry for each entry of the lift's `lifts`, in the same order: the canonical
  bytes of the `fleet-deny/v1` record and of its `deny-payload/v1`.
- `payloads_b64url`, `envelope` and `tap_statement_b64url` are absent. With any other `input`,
  `denies` is absent, too.

The vault reads all of it before anybody is asked. Everything else than this is
`text_not_signable`:

| Fault | `detail` |
|---|---|
| `denies` is missing, too short, too long, or beside another member or another kind of text | none |
| The lift itself can't be read, is for another key, or is dated more than two minutes ahead | none |
| A deny isn't the one that the lift names there: another order, id or digest, or bytes that aren't canonical | `index` |
| A payload isn't the one that its deny names, or the vault can't read it completely | `index` |
| A deny has another `fleet_id`, `issuer` or `computers` than the lift | `index` |
| The lift is dated before the deny. It would count for nothing | `index` |
| The question can't show a name as it is, or is too long even with short names | none |

`detail.index` is the position in `denies`.

The question comes only from the payloads: "Allow again: Cedar (agent …4444) may send email with
the connection gmail to press@example.com on all your computers." The last words stand there for
`"computers":"fleet"`. For this computer alone there are none, and for others it says "on the
computer 0000000b" or "on 3 computers". With several rows, in one deny or in several, it names
the first one and counts all: ", and 2 more. 3 permissions, listed in Alfonso." When the line is
too long, further actions of the first row become "and 5 more". Then names are shortened as in
every other question, a long name of an action, too. At last the sentence that says the number
again goes. The words for the computers and "and 2 more" are never cut.

The answer counts for the lift and its denies: with the question the vault keeps the SHA-256
over the 32-byte SHA-256 digests of `input` and then, for each deny, of its record and its
payload, and it compares that when it signs. There is one signature and one audit row, with the
SHA-256 of `input`. The [key for everyday permissions](#the-key-for-everyday-permissions) never
signs a lift.

Producer samples:
[`approver-sign-lift-v1`](../crates/credentials-module/tests/fixtures/approver-sign-lift-v1/).
The SHA-256 of its `SHA256SUMS` is
`b9fd6707fce6e8baf61eaa4d24002e6a37e11e7fb9b181ab154295de04e2a8cf`.
The folder's README has the command that writes the samples again.

### The key for everyday permissions

Every computer can have a second approval key, the tap key, that signs without "Verify
it's you". It is for everyday permissions only, which need just a press. The vault makes
and keeps it on macOS, Windows and Linux, also where the desktop app keeps the first key
itself. The admission is the same as for the first key: everybody but this computer's
marked Alfonso gets the uniform `not_found` before parameter decoding.

| Method | Parameters | Successful reply |
|---|---|---|
| `approver.tap_key_status` | `{}` | `{state:"none"}` or `{state:"held", public_key_b64url, statement_b64url?, tap_key_signature_b64url?}` |
| `approver.tap_key_create` | `{}` | The same, `held`; the held key if there is one |
| `approver.tap_sign` | `{input_b64url, statement_b64url, payload_b64url}` | `{signature_b64url}` |
| `approver.tap_key_delete` | `{}` | `{state:"none"}` |

A vault that signs with this key lists the capability `approver-tap-key/v1`. A caller offers
none of this before the manifest lists it.

**Everyday** is what one function of the library `cingulate-grant` says, `everyday`, which
every guard calls, too. It is true only if every row lets an agent or a project use a plugin,
an account that is connected through a plugin or a place in it, or websites in the agent's
browser: one, a domain with everything below it, or, since library version 0.6.5, all public
ones. Secrets, saved keys, bots, email addresses, folders, other abilities and automations
need the first key. A later version of the library can say yes to more. A permission that only some vaults and guards
find everyday is not refused for good by the others: they wait for their update.

**Making it** asks nobody and registers nothing. The key is worth nothing until the first
key has signed for it, and the desktop app brings that signature to Connected Devices. So
nobody can slip in a second key through the vault. The public key is the 65-byte
uncompressed SEC1 point. A computer without an id yet gets
`approver_registration_unavailable`.

**The statement** that the first key signs is Connected Devices' text, as RFC 8785
canonical JSON with exactly these three members:

```text
{"approval_key_fingerprint":"<64 hex>","tap_public_key_b64url":"<unpadded base64url of 65 bytes>","v":"ck-tap-key/v1"}
```

**The tap key signs the statement, too.** Connected Devices registers a second key only with
that key's own signature over the same bytes. Without it, a device could name another
device's key as its own. So `approver.tap_key_status` and `approver.tap_key_create` give both
parts that only the vault can make: `statement_b64url`, the statement for the approval key
that this computer has registered now, also if the desktop app keeps that key itself, and
`tap_key_signature_b64url`, the tap key's DER-encoded ECDSA over SHA-256 of the statement.
The two come together. They are absent while no approval key is registered here; register the
first key and ask again. Nobody is asked and no audit row is written, because the signature
approves nothing: the tap key counts only when the first key has signed the statement as
well. The app sends the statement with both signatures to `callosum.local_tap_key_register`:
the first key's as `signature`, this one as `tap_key_signature`.

If the first key is in the vault, too, `approver.sign` signs the statement. It must name
exactly the two keys that the vault holds now. Everything else is `text_not_signable`
before anybody is asked. There are two ways:

- **Alone,** as `input_b64url` and as the only entry of `statements_b64url`. The question is
  "From now on, everyday permissions need only a press, without this check."
- **Together with a card,** as `tap_statement_b64url`. `input` must then be a
  `fleet-signature/v1` or a `signature-list/v1`; with any other kind the call is
  `text_not_signable`. The person answers one question for both. It ends with "From then on,
  everyday permissions need only a press.", and that sentence is never cut. When the line is
  too long, names are shortened as usual. If that isn't enough, the question leaves out the
  list of actions and the sentence "39 permissions, listed in Alfonso.", but still says how
  many more there are. A question that is too long even then is `text_not_signable`, and the
  two can be signed one after the other.

The answer counts for exactly these bytes: the vault keeps the SHA-256 of `input` with the
question or, for both, the SHA-256 over the two 32-byte SHA-256 digests of `input` and the
statement, in this order. It compares that when it signs. The reply has both signatures or
is a refusal. Each signature has an audit row of its own.

**Signing.** `approver.tap_sign` signs exactly one permission record and asks nobody:
`input` is the `fleet-signature/v1` input of one `fleet-grant/v1` record with signer
`device` and the tap key's fingerprint, `statement_b64url` the record's canonical bytes, and
`payload_b64url` its grant payload with `decision: "use"`. The signature is DER-encoded
ECDSA over SHA-256 of `input`. Missing, mistyped or unknown fields give an `invalid_params`
frame. The first failed check in this table decides the refusal; all are `permanent`:

| Code | When |
|---|---|
| `approver_key_missing` | This vault holds no tap key |
| `text_not_signable` | The record or payload can't be read completely or don't belong together, another key's fingerprint, an issue time more than two minutes ahead, another decision, or another text: a list of several, a lift, a "Don't allow", a setting, an envelope or a removal |
| `not_everyday` | One of its rows needs the first key and "Verify it's you". Always so for the issuer `claustrum` |

A failed store refuses `store_error` (`transient`) and nothing is signed. Whether a press is
enough on this computer at all is a setting that Approvals and each guard look at; the vault
doesn't.

**Its end.** The key is destroyed in the same transaction in which the first key goes or
another one takes its place: by `approver.key_delete`, by `fleet.desktop_key_remove`, by
registering another key with `fleet.desktop_key_register`, when Connected Devices lists
another key for this computer or none, and when the vault can't open its own first key and
drops it. Deleting a first key that another registered key has already replaced leaves the
new key's tap key alone. Connected Devices ends its own registration by itself, so the vault
withdraws nothing there.

It is kept like the first key: sealed in the same table, in no list, grant, handle, sync or
transfer, and always dropped by a restore from a backup. Creation, each signature and
deletion write one audit row; a signature's row (`approver_tap_signed`) holds the SHA-256
of `input`.

Recorded calls:
[`approver-tap-key-v1.1`](../crates/credentials-module/tests/fixtures/approver-tap-key-v1.1/).
The SHA-256 of its `SHA256SUMS` is `453198d43068307fa236c7464af569a59c2b1c2e6e5248286c823fba3fd790d5`.

### Fleet record guard (`fleet-guard/v1`)

The vault declares `role_declarations["fleet-guard/v1"]` as
`{"kinds":["fleet-revoke/v1","fleet-grant/v1"]}`. This list tells Connected
Devices to route revokes and grants, not settings, to the guard. A grant result
such as `applied` describes guard state; it does not by itself authorize
credential issuance or use. In `policy` mode, `credential.policy_token` still
authorizes from signed policy, not the guard's effective set.

Only the local Connected Devices module (`reserved:callosum`) can call the
guard methods below, on a route it binds with harness `callosum-self`. With member mapping
on, any other name of its own is a refused channel and every call on it answers
`not_found`; the vault logs `Callosum route refused by its harness name`. Other callers, including federated members and epoch
sealers, get `not_found` before parameter decoding. For admitted callers, each
method requires a parameter object. Missing required fields, unknown fields or
fields with the wrong type return `invalid_params`.

| Method | Parameters | Successful reply |
|---|---|---|
| `fleet.record_deliver` | `{container_b64url}` | `{}` after taking in the delivery. The string contains the signed container in unpadded base64url, at most 143,134 characters (107,350 bytes). Delivery is at least once. |
| `fleet.record_shown` | `{container_b64url}` | `{}` after taking in or discarding a display-only offer. The container has the same encoding and limits as ordinary delivery. |
| `fleet.records_held` | `{cursor?}` | `{containers_b64url, next_cursor?}`. Up to 64 containers, bounded also by the local route frame's body limit. |
| `fleet.records_caught_up` | `{through, fleet_id?}` | `{}` once earlier received delivery requests finish, without waiting for report replies. `through` is the carrier's bucket sequence (an unsigned 64-bit JSON integer). If present, `fleet_id` must be a string of 32 lowercase hex digits; `null` is invalid. |

After its secrets switch, by command or by itself, the vault holds approved secret
permissions back until it has a `fleet.records_caught_up` newer than the switch. It asks for one with
`callosum.fleet_resync {}` right after the switch, and every 60 seconds until it has one. It
does the same after a join while it has
[permissions to ask for](#keeping-permissions-after-a-join).

A container is the JSON object `{record, signer, signature, digests?, payload?}` of
`cortexkit-fleet-records` 0.2.3, at most 107,350 bytes with all its whitespace. Without
`digests`, the signature covers this one record (`fleet-signature/v1`). With `digests`, the
device signed a [list](#one-signature-for-a-whole-card) for a whole card, and this grant is one
entry of it; only a grant signed by a device can have a list. The vault then requires the
record's own digest in the list and a signature over the list. A list of a wrong shape is
undecodable like any other malformed container; a list without the record's digest, or a
signature over something else, is `signature_invalid`.

Each grant of a list travels in a container of its own that carries the whole list. So the
vault checks, stores, returns and removes it without the others, which it may never see. It
stores the delivered bytes and never builds a container anew: `fleet.records_held`, a
restart, a delivery after a recovery and a copy kept for another computer all use exactly
those bytes. A vault that takes lists advertises `signature-list/v1`.

Start listing with `{}`. Echo `next_cursor` as the opaque string `cursor` to
continue, even across a process restart. An absent `next_cursor` ends the scan;
a malformed cursor returns `invalid_params`. A page reflects committed storage
at the time of the request, not a snapshot of all pages taken at the first page.
Paging continues in container insertion order, even if a previously listed
container has gone. The list includes held grants whose delivery deadline has
not passed and all held revokes. The vault returns the exact retained containers,
not re-encoded records. The barrier covers deliveries the vault received earlier,
in ingress order even across route channels; it neither checks for gaps in the
bucket sequence nor changes any answer. Delivery can refuse transient
`machine_id_unavailable` when startup supplied no local machine id. The vault then keeps
nothing of the record except when it [arrived](#when-a-delivery-is-in-time). Delivery,
listing and a caught-up with `fleet_id` can refuse transient `store_error` on
a store failure.

Delivery acknowledges receipt, not acceptance. It does not return a record
verdict in the reply. Undecodable or oversized containers, and containers
whose signatures fail verification, receive `{}` and no report. A refusal at the cheap checks,
including a conflicting digest, neither stores a new answer nor emits a report:
parsing a container does not authenticate it. These refusals are final for that
delivery only and are checked again on redelivery. A display mismatch on a first
delivery does not hold a record; a display mismatch learned for an already held
record can change its held answer and be reported. The vault logs rejected
deliveries without the container.

**Display-only offers (`fleet-guard-shown/v1`).** The vault advertises this capability
when it supports listing and starting revocation of these offers. Only the local Connected Devices
route may offer them, with the same admission and ingress order as ordinary delivery.
Connected Devices offers a grant from its record bucket only for an unknown signer
and no verified revoke, after checking the canonical record, group and issuer and
the paired target's signed applied result for the exact id and record digest. These
offers follow ordinary delivery, independently of `fleet.records_caught_up`, once
per vault start, after `callosum.fleet_resync`, and again ten minutes after an error.
There is no end-of-snapshot or eviction notice.

The vault first discards malformed containers and grants it cannot show from the
signed contents alone. It takes only Claustrum grants for one computer, for one
supported secret action with a website or API-key destination and a valid holder.
An ended timed permission is discarded; `deliver_until_ms` doesn't limit display.
If the contents qualify but this vault has no machine id, it replies with transient
`machine_id_unavailable`. A store failure, a different fleet, or no current fleet
gets transient `store_error`. Otherwise a grant for this computer or from a known
or removed signer is discarded. Discards get `{}`; transient replies have the same
shape as ordinary delivery. In particular, a foreign issuer gets `{}` even when the
fleet also differs.

A qualifying offer is kept only in memory. An identical resend does not refresh it.
Temporary local conditions, including a pending catch-up, do not prevent receipt.
The offer neither verifies the original signer nor changes any permission. It does
not write a record, provide first-arrival evidence, enter `fleet.records_held`, advance
catch-up, or send a result or other call to Connected Devices. Ordinary delivery of
the matching record drops the offer and evaluates the delivery normally. A restart
starts with no offers.

See the [synthetic replay examples](../crates/credentials-module/tests/fixtures/shown-grants-v1/README.md).
Older clients can ignore `shown_grants`. A client that shows these rows must distinguish
them from permissions it can verify locally.

The vault sends `callosum.fleet_result_report` to Connected Devices locally with
`{record_id, record_digest, state, reason?, superseded_by?, seq}`. Connected
Devices acknowledges a durably queued answer with `{queued:true}`. The first
report in a vault process uses `seq:1` and every dispatch increments the same
counter. Connected Devices treats a new vault process as a new sequence. The
vault never stores the counter, a revision or a report outbox. The retry timer
reads both key snapshots and retries failed calls with the current answer. At
startup and after adoption it reports the current answers again. A byte-identical
redelivery of a previously verified held container with an accepted or final
answer also reports that record's current answer again, even if it is unchanged.
It does not force reports for other held records. A changed container or an
answer still `waiting` does not trigger this replay rule. Signing uses
the last answer handed off for dispatch, even if that call is still outstanding;
completion never changes which answer can be signed. Connected Devices chooses
`revision` and `at_ms` when requesting the result signature. The vault reports
only for the current fleet, never for `fleet_mismatch` or while no fleet is named.

Result states (from `cortexkit-fleet-records` 0.2.0): `applied`, `applied_overridden`, `waiting`, `refused`, `expired`, `removed`, `superseded`.
The vault does not produce `applied_overridden`. The table separates the
vault's local classification from the actual reported state and fields. In
particular, the pinned crate accepts only its own `waiting` reasons. A
`refused` result with a re-evaluated local code can later change.

Evaluation decodes first, checks for a reserved id with a conflicting digest,
and replays accepted or final held answers. It then checks kind, issuer, target
computer and, for grants, signer kind, unsupported fleet scope, payload match,
subject, resource, decision and display, in that order. The vault then checks fleet
membership and looks up the signer's key. The verifier checks the container; a bot's grant reaches
`window_ended` only after it would otherwise pass verification. An accepted
grant reports `applied` if an action takes effect. Otherwise display and fleet
checks take precedence over replacement, cancellation, expiry, subject, holder
and action support checks, in that order.

| Local code | Class | Report state and reason |
|---|---|---|
| (none) | applied | `applied`, no reason |
| `record_undecodable` | final | Not reported |
| `record_conflict` | final | Not reported |
| `kind_invalid` | final | Not reported |
| `issuer_invalid` | final | Not reported |
| `wrong_computer` | final | Not reported |
| `signer_kind_invalid` | final | Not reported |
| `payload_mismatch` | final | Not reported |
| `subject_invalid` | final | Not reported |
| `resource_invalid` | final | Not reported |
| `grant_fleet_scope` | final | Not reported |
| `keep_existing_not_covered` (first delivery) | final | Not reported |
| `keep_existing_not_covered` (held batch cancelled or replaced by a newer batch, or held record of a discarded secrets switch run) | final | `refused`, `keep_existing_not_covered` when finalized in recheck; later replays repeat this answer |
| `display_mismatch` | final | `refused`, `display_mismatch` for a held record only |
| `signature_invalid` | final for the container, not the record | Not reported |
| `signer_removed` | final for the container, not the record | `refused`, `signer_removed` |
| `window_ended` | final | `refused`, `window_ended` |
| `no_current_fleet` | re-evaluated | Not reported |
| `fleet_mismatch` | re-evaluated | Not reported |
| `keybook_unavailable` | re-evaluated | `waiting`, `guard_unavailable` |
| `signer_unknown` | re-evaluated | `waiting`, `signer_unknown` |
| `vocabulary_unknown` (including an unresolved group) | re-evaluated | `waiting`, `guard_unavailable` |
| `subject_unknown` | re-evaluated | `refused`, `subject_unknown` |
| `holder_not_bound` | re-evaluated | `refused`, `holder_not_bound` |
| `bound_to_other_agent` (incoming grant conflicts with another holder's inventory) | final for the signed record | `refused`, `bound_to_other_agent` |
| `bound_to_other_agent` (previously accepted row loses the grants-mode holder ranking) | re-evaluated | `refused`, `bound_to_other_agent` if no other row takes effect; otherwise `applied` with no reason |
| `replaced` | ended | `superseded`, no reason; `superseded_by` names the replacing grant |
| `cancelled` | ended | `removed`, no reason |
| `expired` | ended | `expired`, no reason |
| `issued_in_future` (a grant dated more than five minutes ahead, a revoke more than 48 hours ahead) | final | `refused`, `issued_in_future` |
| `window_too_long` | final | `refused`, `window_too_long` |

#### When a delivery is in time

A grant is in time if its container **first arrived** at this vault at or before
`deliver_until_ms`, by the vault's own clock. The time at which the vault judges it doesn't
matter. So a grant that came in time and is held under a re-evaluated code stays held, and
applies whenever the vault can check it, for example after an update that knows its action. A
grant that first arrives later is refused, also if it was held for a while first.

- The time belongs to the exact container bytes. Bringing them again changes nothing. No
  member of a delivery says when it arrived. If a record has several containers, one that came
  in time counts before one that came late, and a late one doesn't end the record while a
  timely one still waits for its check.
- An arrival more than ten minutes before the signed `issued_at_ms` shows that the vault's
  clock was behind. It doesn't count, and the next look sets the time. A clock that was ahead
  never makes a late grant timely.
- The CortexKit service supplies the computer id at registration, before delivery starts.
  If a test service omits the id
  (`machine_id_unavailable`), the vault keeps only the arrival time and a hash of the bytes.
  Only those exact bytes can use that time on redelivery, and only while the record has no
  final answer. The vault forgets the entry 30 days after `deliver_until_ms` if the bytes
  never return. This is not a held record and cannot keep another delivery waiting.
- A grant held by a vault from before schema 96 has no arrival time. It gets the time of the
  first look after the update.
- Not a matter of the window, and unchanged: a removal, the permission's own end, a changed or
  deleted secret, a preparation that another request replaced, and a computer that is out of
  the account. A secret's record whose card never got an answer through Approvals
  (`answer_pending`) ends `expired` with the window.
- After the window, a new card for the same agent and secret replaces the held answer.
  A request for another secret or from another agent leaves that answer in place.
- `fleet.records_held` still lists only grants whose window hasn't ended.
- After a recovery the arrival times are gone with the held records. Only what the vault had
  [accepted before](#pause-after-recovery-and-adoption) needs no window.

#### Evaluating group grants and the migration batch

In both modes the guard accepts `grant-payload/v2` as well as v1. A v2 delivery
does not itself change mode. A group resolves only by exact id and recomputed
digest in the carried vocabulary. The GitHub group digest is SHA-256 of the RFC 8785
canonical JSON encoding of `{"group":"<group id>","kind":"github-action-group/v1","members":[...]}`.
Each member is an object with `id` and `definition_digest`, in action ID order.
The matcher version contributes to the action digest, not directly to the group digest.
A known group's wrong label
or effect is `display_mismatch`. If a group does not resolve, a not-yet-accepted
grant stays held as `vocabulary_unknown`: none of its rows takes effect and its
`replaces` list is not applied. If a group in an already accepted record later
stops resolving, all rows of that record go out of effect, but prior
replacements stay in force. Only restoring the exact group brings its rows
back. The migration offers the three groups from GitHub vocabulary v1.4.
New bot grants can also include [additional groups](#one-card-for-new-groups).
Grants keep working while the exact groups they name remain in a carried version.

In grants mode an incoming grant that would bind a repository already held by
another Fonso is refused as a whole, including a mixed grant with other valid
rows. A byte-identical resend stays refused after the incumbent loses access;
only a fresh, signed grant can apply. Policy-mode deliveries are unaffected.

For previously accepted grants, the inventory chooses one holder per repository.
Each accepted row is sequenced when it first passes the other row checks, not
when its grant was first accepted. The surviving row with the lowest such
sequence wins, even while paused; unsequenced rows rank after sequenced rows,
by grant id. All eligible rows for the winning holder can take effect. Rows for
other holders are `bound_to_other_agent` until the winner has no surviving
rows. Both rules apply to v1 and v2 rows alike.

The re-approval card for the Secrets switch and the card
[after a join](#keeping-permissions-after-a-join) use `decision:"keep_existing"`.
A Secrets switch record must match an id that this vault prepared; the ids stay
stored after the switch. A record for a join must match both the id and digest
that the vault prepared for its list. A foreign issuer fails `issuer_invalid`
first. A verified delivery past its deadline ends `window_ended` without
reserving the id.

For verification, startup, a key change and a retry, the vault calls
`callosum.paired_devices_read {}` and `callosum.peer_keys_read {}` locally. The
first supplies `devices` rows identified by `class`, `fingerprint` and
`pairing_id`; approval-key rows carry `approval_key_fingerprint`,
`approval_key_source`, `fleet_records`, `fleet_since_ms` and optional
`vouched_by`. The vault accepts paired-devices v9 (and older replies). `attested_by`
on a `phone` row does not change which keys count for fleet verification.

**A class that the vault doesn't know.** Connected Devices may list a `class` that is newer than
this vault, in either reply. The vault leaves out that row and uses the others. Every other
fault in a row still refuses the whole reply. For a device that is left out:

- Its signatures don't count: records it signed stay `signer_unknown`.
- It isn't removed. Its approval key stops counting without a removal on record, and counts
  again from the same `fleet_since_ms` when the vault knows the class.
- While a removal that it signed is held, `fleet.records_caught_up` gets its `{}`, but doesn't
  end the pause of the fleet or the wait after a secrets switch. Otherwise a permission that the
  removal ends could come into effect. The vault keeps the notice, asks for no other one, and
  applies it when the removal counts or its signer isn't listed any more.

The object `self` names this computer: `{"static_public_key_hex": "…"}`. While the account
service says that this computer was removed from the person's account, `self` also has
`"removed_from_account": true` (see
[below](#a-computer-that-was-removed-from-the-account)). The member is never `false`: without
it, or without `self`, the computer was not removed. Any other value, or a `self` that is no
object, refuses the whole reply.
A `phone` row with approval metadata may carry `approval_public_key_b64url`,
the Connected Devices consent key as strict unpadded base64url of a 65-byte,
uncompressed, on-curve SEC1 P-256 point. If `approval_key_form` is present on
a phone row, it must be `p256_sec1` and accompany those bytes. The vault uses
the consent key only if its SHA-256 matches `approval_key_fingerprint` and
never consults the vault registration for that row.
For `phone` rows without the member and for `app` rows, the vault still requires
a vault-registered approval key with a matching fingerprint.
The local desktop appears as a separate optional `self_app`, with an approval
fingerprint, source `self`, `fleet_records: true` and a `fleet_since_ms`.
An `app` or `self_app` may include both `approval_key_form` and
`approval_public_key_b64url`, or omit both. The bytes use strict unpadded
base64url; the form is `p256_sec1` (as for phones) or `rsa2048_spki` (294-byte
canonical RSA-2048 Subject Public Key Info, exponent 65537). The desktop
`approval_key_fingerprint` must equal the lowercase hex SHA-256 of the exact
decoded key bytes. A malformed key or mismatched desktop fingerprint refuses the
whole reply. The vault validates desktop keys from this reply but does not use
them for fleet verification.

`peer_keys_read` supplies `peers`; computer rows with a `machine_id` can announce a
single current `fleet_record_ed25519` entry in `key_record.keys`, with `pub`
(32 bytes in lowercase hex) and `version` (decimal string). The vault can use
previously observed versions only for computers still listed. A restore clears
peer key history, so only versions reported again are available for peers. For
its own machine id, the vault uses the current key plus keys from its own-key
history for that id; it never uses history recorded under another id. Computer
keys never authorize grants. Refusals, transport failures and malformed
snapshots are not empty rosters. Each reply is a separate observation of its own
roster; the vault reconciles both together only after both replies validate.

A secret or saved-key grant is cancelled only by a revoke that names its record id
(`grant_id`, alone or with the row and the `use` action) and is addressed either to
`"fleet"` or to exactly the computers the grant lists. A revoke for other computers, for
several computers, or that cancels by subject doesn't touch it. The revoke must verify like
any other: it is signed by a counted approving device or by the vault of a computer that is
paired now, and names the current fleet. A computer removed from the fleet can't remove
permissions.

A verified own revoke applies like any other revoke, even with no matching
intent. If it is the revoke of another computer's grant that this vault asked for, delivery
marks that removal finished. If its canonical bytes match an `unsent` or `accepted` intent, delivery
sets that intent `signed` and drops the corresponding local removal in the same
transaction. The verified revoke keeps the row removed. A matching `refused`
intent is not advanced to `signed` on delivery.

#### A computer that was removed from the account

A person can remove a computer from their CortexKit account, for example because somebody
else gets it. From then on, the permissions that the person gave for their computers don't
count on it: neither for bots nor for saved secrets and keys. Removal pauses the permissions
without extending their lifetimes. Those still valid resume on return to the same account.

**How the vault learns it.** From `self.removed_from_account` in the replies of
`callosum.paired_devices_read` and in the notices of `callosum.paired_devices_watch`.
Connected Devices keeps the member until the computer is signed in to the same account again,
or until `fleet.list` names another fleet in `current` than at the removal. The vault goes by
the member alone. It stores the state with the devices of a read, and at once for a notice; it
doesn't wait for a next read. A failed read, a refused call and a malformed reply say nothing,
so the stored state stays. It survives a restart. A recovery forgets it, because the backup may
come from another computer, and the next read brings it again. Each change writes one audit
row, `fleet_computer_removed` or `fleet_computer_returned`.

**What changes on a removed computer:**

- No fleet grant is in effect. `credential.policy_token` refuses `grant_not_in_effect`, a use of
  a secret or saved key finds no grant, and `secret.list` shows the grant as `held`. The stored
  answers to signed records and the reports about them stay as they are.
- Nobody is asked for a new permission. `secret.use` for a Fonso answers `not_found` with the
  reason `computer_removed`, `secret.ssh_sign` and every other caller get the plain
  `not_found`. That holds also for a permission for once or for the session that was given on
  this computer, including one-time SSH approvals. `secret.list` shows them as `held`.
  If the computer joins a different fleet while still removed, the join ends those temporary
  approvals and closes the old cards. A different owner cannot resume them.
- What prepares or files a fleet permission refuses as it does while the current fleet has no
  name: `manifest.propose_bindings` with `fleet_unnamed` for a non-empty list,
  `secret.request_flow_approval` with `invalid_params`, and the secrets switch with
  `no_current_fleet`. A vault does not switch secret permissions by itself. A card that was
  prepared before and not sent yet waits until the computer is back.
- `fleet.record_sign` refuses every record with `computer_removed`.
- `permissions.list` keeps showing the `fleet:` rows and paused temporary approvals,
  each with a `problem`.

**What stays the same.** `fleet.current`, sealing, opening, epochs, `fleet.list` and
`fleet.adopt` work as always; only the
[list that a join keeps](#keeping-permissions-after-a-join) is empty. Taking a permission
away doesn't look at the removal either: a removal in a
list, a signed revoke and a `grant.revoke` event work as always, for the current fleet. A
permission that was taken away in the meantime doesn't come back with the computer.

If a computer is removed and its fleet is paused, the removal is what the vault answers.

#### Pause after recovery and adoption

Recovery discards held and accepted fleet records, local revoke intents and local
removals, and pauses the named current fleet in the same transaction. It keeps the id and
digest of every grant that was accepted, so that the permission survives: when Connected
Devices delivers exactly the same record again, the vault accepts it even after its
delivery deadline. Its signature is checked again, and it takes effect only after the
pause. Not kept are grants that had expired, grants with a local removal that no signed
revoke confirmed yet, and secret grants on hold because the secret's destination changed; a
grant the vault had not accepted before is refused after its deadline as always. If no fleet is
named, recovery pauses nothing. An adopt or join that changes the current fleet
pauses the new fleet in the change transaction, including re-adoption after
`fleet.drop`. Neither an `adopted: false` reply nor an upgrade alone adds a pause.
The pause survives restart. Accepted grants on a paused fleet are held and
listed but are not in effect, so redelivered grants cannot take effect before
the corresponding revokes are redelivered. A call that such a secret or saved-key grant
covers is refused with `grant_revocations_pending` (`transient`) until the pause ends, and
`secret.list` shows the grant as `held`.

Only `fleet.records_caught_up` naming the current fleet clears its pause, and not while a removal
waits that was signed by a device of an unknown class (see above). The
same write records `through` for that fleet without comparing it to earlier
values. An omitted or different `fleet_id` still gets the delivery barrier and
does not change fleet state. There is no separate resync call. Before sending
caught-up, Connected Devices waits for this guard process to answer the
revokes and settings addressed to this computer through the bucket sequence
named by `through`. Recovery runs with the vault stopped, so this barrier
follows redelivery to the restarted guard. A carrier that still omits
`fleet_id` leaves a paused fleet paused.

**Recovery limits:**

- A `claustrum` revoke queued by Connected Devices but unsigned before recovery
  is refused with `revoke_not_requested` when retried against the same fleet:
  the intent is gone. It can still appear pending in Approvals; the operator
  must revoke again.
- Recovery preserves only the own-key history present in the backup. A key
  first recorded after the backup is lost from that history. If the restored
  current key is different, an own revoke signed with the lost key no longer
  verifies.

`fleet_guard_caught_up_keeps_the_pause_until_an_earlier_delivery_commits` in
[`callosum_fleet/tests.rs`](../crates/claustrum-daemon/src/callosum_fleet/tests.rs)
pins the barrier and reply. `recovery_keeps_redelivered_grants_paused_until_matching_caught_up`
in [`inventory_tests.rs`](../crates/credentials-core/src/fleet_record_guard/inventory_tests.rs)
and `restoring_backup_retains_earlier_own_keys_but_loses_keys_added_after_backup`
in [`delivery_tests.rs`](../crates/credentials-core/src/fleet_record_guard/delivery_tests.rs)
pin the recovery behavior.

Producer samples: [`crates/credentials-module/tests/fixtures/fleet-revoke-v1/`](../crates/credentials-module/tests/fixtures/fleet-revoke-v1/), regenerate with `CK_EMIT_FLEET_REVOKE_VECTORS=1 cargo test --locked -p claustrum-daemon --lib --features credentials-core/test-support fleet_revoke_producer_samples_are_pinned`.

## 19. Module-owned secrets (`module_secret.*`)

Each daemon-attested module has a private space, separate from credentials. Admission
runs before caller routing and parameter decoding. Only a route-bound
`Principal::Reserved` with a present caller attestation whose claim is `own`, a module
id matching `^[a-z0-9][a-z0-9._-]{0,63}$`, and no bearer parameter is admitted. The
attestation's `first_party` mark is not required. Relay, missing-attestation, direct,
enrolled, handle, member, phone and refused callers all receive the same `not_found`
body, even with malformed parameters. The owner comes only from the route, never a
parameter. No grant can expose another module's items.

All four operations use closed parameter objects. A name matches
`^[a-z0-9][a-z0-9._-]{0,63}$`. Values use canonical standard base64 with padding, no
whitespace and canonical trailing bits, and decode to 1–65,536 bytes. An
`expected_version`, when present, is an integer of at least 1. Unknown fields, wrong
types, bad names, invalid base64 and out-of-range values return
`invalid_params`/`permanent` before any store access or write.

| method | params | success body |
|---|---|---|
| `module_secret.put` | `{name, value, expected_version?, protected?}` | `{name, version, created}` |
| `module_secret.get` | `{name}` | `{name, version, value, protected}` |
| `module_secret.delete` | `{name, expected_version?}` | `{deleted: true}` |
| `module_secret.list` | `{}` | `{items: [{name, version, protected, state, updated_at_ms}]}` |

These bodies appear inside `result`. Get and list are Query operations; put and delete
are Mutate operations. Lists are sorted by name and contain no values; state is
`active` or `corrupt`. A module can hold at most 64 items. Creates start at version 1;
replacement increments the version and restores state to `active`.

Put checks an existing item's protection first, then an expected-version mismatch,
then refuses `protected: true` with `invalid_params` (protection is create-only).
Otherwise it replaces the item without changing protection. For an absent item,
expected-version presence refuses before the item-count limit is checked. Delete
checks absence, protection, then expected-version mismatch, in that order. Refused
writes change neither items nor audit rows. Successful writes and their audit row
commit atomically.

Get returns `corrupt` for an already quarantined row without opening it. Key mismatch
returns `vault_locked` without a write. Other open failures quarantine only the exact
observed active row and return `corrupt`; failed quarantine returns `store_error`.

### Module-secret refusals

Every refusal is a `Response` with `result.error.{code, class}`, never a classless
transport `Error`. The fixture `module_secret_wire_contract.json` is generated from
the daemon code and pins every success body and refusal. The refusal table is checked
against `ModuleSecretError` in both directions.

| code | class | meaning |
|---|---|---|
| `invalid_params` | `permanent` | Closed-object decoding or input validation failed; also an attempt to protect an existing item. |
| `not_found` | `permanent` | Caller not admitted, or the caller's item is absent. |
| `module_secret_protected` | `permanent` | A protected item cannot be replaced or deleted by its module. |
| `module_secret_version_conflict` | `permanent` | Compare-and-replace/delete did not match, or compare-and-replace named an absent item. |
| `module_secret_limit` | `permanent` | Creating another item would exceed 64 items. |
| `corrupt` | `permanent` | The stored item is quarantined or failed to open. |
| `vault_locked` | `transient` | The master key cannot be resolved or does not match the envelope. |
| `store_error` | `transient` | A store transaction, audit append or quarantine failed. |

## 19a. Engram's recovery-copy key (`recovery.derived_key`)

`recovery.derived_key` is a `Mutate` operation because it appends an audit row.
It uses the `module_secret.*` admission rules (§ 19) and additionally requires the
route-bound principal to be `reserved:engram`. The route must have a caller
attestation with claim `own`; the `first_party` mark is not required. The vault
refuses any `handle` or `enrollment_token` parameter, even with a `null` value.
Neither a grant nor a bearer can authorize the call. Admission runs before
decoding the closed parameter object `{"purpose":"engram/recovery-copy/v1"}`.

The success `Response` body is `{"result":{"key_b64url":...,"recovery_key_id":...}}`.
`key_b64url` is the 32-byte Engram recovery-copy key (HKDF-SHA256 with no salt and
the purpose as the info label), encoded as unpadded RFC 4648 § 5 base64url.
`recovery_key_id` is the same 32-character lowercase hex id shown by `ck auth status`.
The vault commits `recovery_derived_key_served` with actor `reserved:engram`, the
recovery key id, and no alarm before building the success reply. It does not
return the recovery words or the vault's master key.

Refusals are `Response` bodies of the form `{"result":{"error":{"code":...,"class":...}}}`
with no key or id fields. Checks run in the following order; an unfinished change
blocks release even if there is no confirmed key.

| code | class | meaning |
|---|---|---|
| `not_found` | `permanent` | The caller was not admitted, regardless of parameter validity. |
| `invalid_params` | `permanent` | The parameter object did not decode, or the purpose was not `engram/recovery-copy/v1`. |
| `recovery_change_unfinished` | `transient` | A pending recovery row exists; no audit row is appended. |
| `no_recovery_key` | `permanent` | No confirmed recovery key is kept. |
| `recovery_key_unreadable` | `permanent` | The confirmed recovery key did not open. |
| `store_error` | `transient` | A store read failed, or the release audit row could not be appended or committed. |

Pinned request, response and derivation samples: [recovery-derived-key-v1](../crates/credentials-module/tests/fixtures/recovery-derived-key-v1/).

### Fleet recovery key fingerprints

On startup, after moving to another hub, and when the kept recovery key changes,
a vault with a fleet record signing key publishes its recovery key state to
`vault-recovery-key` under its own hub box id. It reports the public fingerprint
of its confirmed key, or `null` if it keeps none. A pending change does not
change the report until confirmed. A vault without a fleet record signing key
does not publish. Vaults can read the whole bucket, write only their own row,
and cannot delete entries. The recovery key itself never leaves the vault on
this path.

The JSON envelope has `v: 1`, `body` (a JSON string), `signature_b64` (RFC 4648
standard base64), and `key_id` (the fleet record signing key's id). The body is
`{"v":1,"box_id":"<box id>","recovery_key_id":"<32 lowercase hex>"}`, or the same
body with the required `recovery_key_id` member set to `null`. The Ed25519 signature
covers `ck-vault-hub/recovery-key/v1` followed by a NUL byte and the exact UTF-8
bytes of the body string. The receiver checks the body box id against the bucket
key and uses the paired computer's bound fleet record public key, not a key
supplied in the envelope. It ignores its own row and unverifiable rows. A
verified `null` means the computer keeps no key; a missing, deleted, or
unverifiable row means the computer has not reported. Older vaults expect a
string and ignore a `null` row as an invalid body.

Live `admin.status` includes `fleet_recovery_key_id` (the agreed id of at least
one verified peer, otherwise `null`) and `fleet_recovery_key_conflict` (`true`
when verified peers report different ids, otherwise `false`). Verified `null`
rows do not count for agreement or conflict. `fleet_recovery_key_known` is
`true` only after a complete bucket snapshot, with at least one paired peer
computer and a verified row (id or `null`) for every paired peer computer. An
unbound computer or a computer that has not reported keeps it `false`; phones
and apps do not count. A disconnect, bucket reset, or changed bindings make it
`false` until a complete snapshot meets those conditions again.

`ck auth status --json` emits the three members after `recovery_wrap`, in that
order; offline they are `null`, `false`, and `false`. The CLI also reports
`fleet_recovery_key_known: false` when a live vault omits it. The human status
and the desktop `recovery.status` reply are unchanged. See the
[v1.1 signed record and CLI samples](../crates/credentials-module/tests/fixtures/recovery-key-fleet-v1.1/)
and the [original v1 samples](../crates/credentials-module/tests/fixtures/recovery-key-fleet-v1/).

## 19b. Passkey recovery files (`recovery.passkey_prepare`, `recovery.passkey_seal`)

Both operations are `Mutate`, with no grant selector. Prepare allocates a
request and can evict an older one, so it is not a retryable query. Seal makes
an encrypted recovery file for the kept key or for an open create request.

**Admission and frames.** Both operations require the daemon's
`operator_app: alfonso-desktop` stamp (§ 20) on a `Direct` bind with no Callosum
identity, scope or federated scope. Phone, unstamped, scoped and federated routes
receive the classless `operator_carrier_required` route `Error` from § 20,
before parameter decoding or request lookup, with no request created or
consumed. With a captured bind, the request must still match its channel and
live epoch and must not carry `enrollment_token` (even `null`); otherwise the
result is the uniform `not_found`. The vault drops a reply if its route's epoch
has retired by delivery time.

Send a route `Request` body with `method` and `params`. Both success and
classified refusals are `Response` bodies wrapped in `result`; refusals carry
`result.error.{code, class}` with no file or id fields. Confirmation refusals
can carry the extra fields described below. All `_b64url` fields are canonical,
unpadded RFC 4648 § 5 base64url. `request_id` and `recovery_key_id` are each 32
lowercase hex characters.

**Prepare.** Send `recovery.passkey_prepare` with exactly `{}` for the kept
key. The vault checks, in order, for a pending recovery change, a confirmed
recovery key, and whether that key opens. To make a file during creation, send
exactly `{"create_request_id":"<32 lowercase hex>"}`, using the `request_id`
returned by `recovery.key_create_prepare` (§ 19c). This binds the passkey
request to the prepared key instead and skips the checks for pending and kept
keys. An unknown, expired or other-surface create request is `request_unknown`.
An explicit `null` is `invalid_params`. On success, `result` contains:

| Field | Value |
|---|---|
| `request_id` | Random id for this prepare. |
| `rp_id` | `recovery.cortexkit.io`. |
| `prf_input_b64url` | 32 random bytes (43 characters encoded). |
| `recovery_key_id` | The kept key's id, or the prepared key's id for a create-bound request. |
| `expires_at_ms` | Prepare's Unix wall-clock time in milliseconds plus 600,000, for display only. |

The vault writes no row. It keeps at most four open requests in memory, and a
fifth prepare evicts the oldest. Each expires after 600,000 ms on the daemon's
monotonic clock; a create-bound request ends earlier if its create request ends
first. A restart forgets them all. A request is not bound to the route that
prepared it. Any admitted desktop route may seal it by id.

**Passkey step.** The app creates or selects a recovery credential for
`recovery.cortexkit.io` and passes the decoded `prf_input_b64url` bytes unchanged
as the WebAuthn PRF extension's `eval.first`. The 32 bytes from `results.first`
are the secret to send in `prf_output_b64url`. To open a saved file, the app uses
the credential id and PRF input from its header with that same RP and mapping;
the file does not record the RP. The vault never receives or checks a WebAuthn
response, challenge or signature. It cannot distinguish authentic `results.first`
from caller-chosen bytes. A file alone does not open the recovery key; anyone
holding both the file and its PRF output can open it.

**Seal.** Send `recovery.passkey_seal` with exactly `request_id`,
`credential_id_b64url` (1 to 1,023 opaque bytes decoded), and
`prf_output_b64url` (32 bytes decoded, not all zero) in `params`. Some authenticators
return 32 zero bytes when they have no PRF, and a file sealed under those would open for
everybody. The app tells the person to choose another passkey. After admission:

1. Validate the entire parameter object; missing, extra or non-string fields
   and invalid lengths or encodings refuse without touching the request.
2. Look up and remove the open request as one operation. Unknown, stale,
   evicted and consumed ids all get `request_unknown`. Only one seal can claim
   an id, and it stops counting toward the cap immediately.
3. If bound to a create request, check that the create request is still open
   for this surface and has recorded fewer than eight files. Seal for its
   prepared key and record one passkey file only after sealing succeeds. These
   steps happen under one hold of the create table lock. There is no second
   `operator.confirm` check and no audit row yet. A failed seal records nothing
   and leaves the create request confirmable. If confirm takes the create request
   first, seal returns `request_unknown` and no file. Skip steps 4–6.
   For a kept-key request, check pending and confirmed rows as in prepare,
   then require the confirmed key id to match the one saved at prepare.
4. On the still-live sealing route, ask the supervisor on channel 0 for
   `operator.confirm`, with `summary` exactly `Make a recovery file that your
   passkey opens` (one line), that route's `route_channel` and `route_epoch`, and
   no `kind` or `operation`. Only `{"op":"operator.confirm","outcome":"confirmed"}`
   allows the seal to proceed. The person answers the daemon's prompt; the
   calling route cannot answer it. The check authorizes the seal, not the
   origin of the PRF output.
5. Recheck the recovery rows and key id. Hand off seal-and-append only if the
   epoch is still live. If it retired before hand-off there is no audit row or
   reply; if it retires after hand-off the audit row can commit but the reply is
   dropped. The request remains consumed in either case.
6. Seal with a fresh random nonce and commit `recovery_key_passkey_exported`
   before building the reply. Its actor is `operator_app:alfonso-desktop`, its
   `payload_hash` is the recovery key id, it has no credential id, and its alarm
   is `AdminWrite`. It records sealing, not delivery or saving.

On success, `result` contains `file_b64url` (the complete binary file),
`file_name`, and `recovery_key_id`. The suggested name is
`cortexkit-recovery-<first 8 hex of recovery_key_id>-<first 8 hex of SHA-256(credential id)>.ckrec`.
The vault does not save the file; the app saves the returned bytes where the
person chooses. The file consists of the `ck-recovery-passkey/v1\n` tag, a
big-endian two-byte credential id length, the credential id, the 32-byte PRF
input, the 16 raw recovery key id bytes, a 24-byte nonce, and 48 bytes of sealed
recovery key. See the [passkey file vectors](../crates/credentials-core/tests/vectors/recovery-passkey-v1/)
for the byte layout and wrap-key derivation.

| Code | Class | Meaning |
|---|---|---|
| `not_found` | `permanent` | The captured bind did not admit the request. |
| `invalid_params` | `permanent` | The closed parameter object or one of its values was invalid. |
| `request_unknown` | `permanent` | No matching open passkey or create request on this surface. |
| `file_limit_reached` | `permanent` | The create request has already recorded eight files. |
| `recovery_change_unfinished` | `transient` | A pending recovery row exists, even if there is no confirmed key. |
| `no_recovery_key` | `permanent` | No confirmed recovery key is kept. |
| `recovery_key_unreadable` | `permanent` | The confirmed recovery key did not open. |
| `recovery_key_changed` | `permanent` | The confirmed id no longer matches the request's id. |
| `approval_declined` | `permanent` | The daemon declined confirmation; `reason` explains why (for example, `person` or `backoff`). A `backoff` can include `retry_after_ms`. |
| `approval_unavailable` | `transient` | Confirmation was unavailable; includes a `reason` (for example, `no_presence` or `timeout`). |
| `store_error` | `transient` | A store read, random draw, seal or audit append failed, or the supervisor rejected the vault's confirmation request as invalid or not permitted. |

For seal, once lookup begins, **prepare again and repeat the passkey step**
after a refusal. Retrying an otherwise valid seal on the same id gets
`request_unknown`, including after decline or a transient error. `transient`
only means a later run of the whole flow may succeed; it never promises the
original seal can be retried. Admission and `invalid_params` leave any open
request untouched.

Pinned frame bodies: [recovery-passkey-v1](../crates/credentials-module/tests/fixtures/recovery-passkey-v1/).

## 19c. Desktop recovery-key creation (`recovery.key_create_prepare`, `recovery.key_create_confirm`)

Prepare and confirm are `Mutate`, with no grant selector. Prepare allocates an
in-memory request and can evict an older one. Confirm claims a request and
keeps its key in the vault. The same desktop route provides `recovery.status`
(`Query`) and `recovery.key_change_discard` (`Mutate`).

**Admission and frames.** The daemon must have stamped the route
`operator_app: alfonso-desktop` (§ 20), on a `Direct` bind with no Callosum
identity, scope or federated scope. Other routes get the classless
`operator_carrier_required` route `Error` before parameter decoding or
request lookup. A captured bind that does not match the channel and live epoch,
or a request that carries `enrollment_token` (even `null`), gets the uniform
`not_found`. Neither admission refusal creates or consumes a request. Send a
route `Request` body with `method` and `params`; successes and classified
refusals are `Response` bodies wrapped in `result`. Classified refusals have
`result.error.{code, class}` and never include the words. Approval refusals
can include the extra fields below. The vault drops a reply if its route's
epoch has retired by delivery time.

**Prepare.** Send `recovery.key_create_prepare` with exactly
`{"replace":false}` to create, or `{"replace":true}` to replace. After admission:

1. Validate the parameter object and boolean, then refuse if a pending
   recovery row exists.
2. With `replace: false`, refuse if a confirmed row exists, even if it is
   unreadable. With `replace: true`, refuse if the confirmed row is missing.
   Record the baseline: no row, a readable key's id, or the SHA-256 digest of
   an unreadable row's sealed bytes. Replacement is allowed over an unreadable
   row, with the separate summary below.
3. If the route is still live, ask the supervisor for `operator.confirm` on
   channel 0, with its `route_channel` and `route_epoch`, no `kind` or
   `operation`, and the `summary` exactly `Create a recovery key` for creation,
   `Replace the recovery key` for readable replacement, or
   `Replace the unreadable recovery key` for unreadable replacement.
   Only `confirmed` proceeds.
4. Re-read the store: check for a pending row, then read the confirmed key
   (distinguishing an unreadable key from other read failures). Refuse if the
    confirmed state differs from the baseline, including an unreadable row
    whose sealed bytes have changed. Generate a new key;
   insert the request and build the reply only while the route is live. A
   route that retires during approval gets no request or reply.

| Success field | Value |
|---|---|
| `request_id` | Random 32-character lowercase hex request id. |
| `words` | 24 lowercase recovery words separated by single spaces. Treat them as a secret. |
| `recovery_key_id` | The new key's 32-character lowercase hex id. |
| `expires_at_ms` | Prepare's Unix wall-clock time in milliseconds plus 600,000, for display only. |
| `fleet_recovery_key_id` | The id of the recovery key that the person's other computers agree on. Left out when the vault knows none or they differ. The new key is never that one, so the person gets a second key: say so before they keep it, and offer [the import](#19e-desktop-recovery-key-import-recoverykey_import) instead. |

Prepare writes nothing to the store, audit log or `recovery/` directory. The
vault holds at most four open create requests, separate from passkey requests;
a fifth evicts the oldest across desktop and authenticated admin requests.
Each expires after 600,000 ms on the daemon's monotonic clock, even without
another request. A restart forgets them all. Each request belongs to the
surface that opened it. It can record up to eight files, counting passkey and
password files together. Hitting the file cap does not consume the request.

**Confirm.** After the person says they kept the words, or after the app has
saved a recovery file made for the create request, send
`recovery.key_create_confirm` with exactly `request_id` and `recovery_key_id`
in `params`. Both values must be strings of 32 lowercase hex characters. After
admission:

1. Validate the entire object before touching the request. An admitted
   confirm with valid params checks the request's surface and removes it
   atomically. Unknown, expired, evicted, consumed and other-surface ids all get
   `request_unknown`. An other-surface confirm leaves the request untouched.
   Any live admitted route on the opening surface may claim the request,
   including after reconnecting.
2. Refuse if `recovery_key_id` does not match the id in that request. This
   consumes the request, so a valid retry on the same id gets `request_unknown`.
3. Hand the change off only while the route epoch is live. Under the recovery
   change lock, check for a pending row, read the confirmed key and compare
   its state with the saved baseline, including readability and, for an
   unreadable row, its digest. A retired epoch before hand-off
   leaves the vault unchanged; after hand-off the change can commit even if
   the reply is lost. The request remains consumed in either case.
4. Stage the change, publish the master-key wrap, and commit with audit actor
   `operator_app:alfonso-desktop` (or `route-admin` for authenticated admin).
   The keep and one export audit row per recorded file commit together, with
   the same actor and new key id. A file only counts if it was recorded before
   confirm took the request. The vault retries a failed wrap publication
   once; if the retry fails, startup repair settles the pending change. If the
   commit fails after publication, the live heal retries the keep with the
   same file rows. A startup heal has no in-memory file record and keeps only
   the key and its keep row. Confirm returns success only if the vault can
   establish that the request's key was kept. A writer that has lost the
   store's write lease leaves settlement to the process that now holds it.
   On successful replacement, the vault prunes old wraps; a prune failure
   does not invalidate the new key.

Success is `{"result":{"recovery_key_id":"<32 lowercase hex>"}}`: keep the file
or words and their id. Failure to publish the new key's fingerprint to peers
does not change this reply.

**Refusals.** Prepare refusals leave no words outstanding. For confirm,
resolve the outcome using the rule below; do not resend confirm.

| Code | Class | Operation | What the app does |
|---|---|---|---|
| `invalid_params` | `permanent` | Prepare | Correct the params before preparing again. |
| `recovery_change_unfinished` | `transient` | Prepare | Resolve the pending change before preparing again; offer Discard if it persists after reopening. |
| `recovery_key_exists` | `permanent` | Prepare | Offer to replace the kept key explicitly. |
| `no_recovery_key` | `permanent` | Prepare | Offer to create instead of replacing. |
| `approval_declined` | `permanent` | Prepare | Stop the flow and show `reason` (e.g. `person` or `backoff`); respect `retry_after_ms` if present. |
| `approval_unavailable` | `transient` | Prepare | Show `reason` (e.g. `no_presence` or `timeout`) and offer to prepare when approval is available. |
| `recovery_key_changed` | `permanent` | Prepare | Start over with the vault's current recovery state. |
| `store_error` | `transient` | Prepare | Offer a fresh prepare after the failure clears. |
| `operator_carrier_required` | classless route `Error` | Prepare | Start from the trusted Alfonso desktop route. |
| `not_found` | `permanent` | Prepare | Start a new prepare on the live route without `enrollment_token`. |
| `invalid_params` | `permanent` | Confirm | The params were invalid; the request was not consumed. |
| `request_unknown` | `permanent` | Confirm | No open request with that id on this surface. |
| `recovery_key_mismatch` | `permanent` | Confirm | The id did not match the prepared key. |
| `recovery_change_unfinished` | `transient` | Confirm | A pending change remains; the new key may still be kept. |
| `recovery_key_changed` | `permanent` | Confirm | The kept key state changed after prepare. |
| `store_error` | `transient` | Confirm | The store operation failed. |
| `operator_carrier_required` | classless route `Error` | Confirm | The trusted Alfonso desktop route was required; the request was not consumed. |
| `not_found` | `permanent` | Confirm | The bind did not admit the request; it was not consumed. |

**Client rule.** Save the file before sending confirm. If saving fails, or the
person cancels, abandon the request without confirming. Send confirm at most
once for a create request. Never retry confirm to settle an unknown outcome:
a refusal of a later confirm cannot clear an earlier lost or indeterminate one.

After confirm, keep the file or words if the vault shows the prepared
`recovery_key_id` kept. A client may declare its saved copy safe to discard
only after a definitive refusal of the request's only confirm and a readable
status from that vault showing `recovery_key_unreadable: false`,
`recovery_change_pending: false`, and a different or `null` `recovery_key_id`.
This never applies to a copy of the previously kept key.

**Indeterminate confirm.** If the reply is lost or unusable, and status does
not show the prepared id kept, keep the copy. Also keep it if status fails,
the kept key is unreadable, or a change is pending and the prepared id is not
yet kept. A handed-off confirm may still commit, so the old id alone is not
evidence to discard. Stop the vault, wait for it to exit, start it to let startup
heal finish, and check status again. Only a readable status with no pending
change and a different or `null` id makes the new copy safe to discard then.
If the change is still pending after restart, offer to discard it. A successful
discard voids the discarded change's copy, not the previously kept one. The
terminal equivalent is `ck auth recovery-key create --replace --discard-pending`,
which also starts a new replacement after the discard.

Pinned frame bodies and a test-only words-to-id sample:
[recovery-create-desktop-v1](../crates/credentials-module/tests/fixtures/recovery-create-desktop-v1/).

**Status.** Send `{"method":"recovery.status","params":{}}`. This is a read,
with no computer check and no watch. Read on screen open, after each desktop
operation and when the route reopens. The successful `result` has exactly these
fields:

| Field | Value |
|---|---|
| `recovery_key_id` | The readable kept key's 32-character lowercase hex id, or `null`. |
| `recovery_change_pending` | Boolean: an unfinished change exists, even if its pending row cannot be opened. |
| `recovery_key_unreadable` | Boolean: a confirmed row exists but the vault cannot open it. Its id is `null`. |
| `kept_at_ms` | Unix milliseconds from the newest keep audit row whose recorded id matches the readable key. Creation, replacement, import and adoption on recovery count; master-key rotation does not. `null` if there is no readable key or no matching audit row. |
| `passkey_file_made_at_ms` | Unix milliseconds from the newest passkey export row for the readable kept key, or `null` if there is no readable kept key or matching row. |
| `password_file_made_at_ms` | Unix milliseconds from the newest password export row for the readable kept key, including offline exports, or `null` if there is no readable kept key or matching row. |
| `passkey_file_older_key` | Boolean: a passkey file was made for a different key, but none has been made for the readable kept key. `false` if there is no readable kept key. |
| `fleet_recovery_key_id` | 32 lowercase hex characters when the verified peers agree on a key id, or `null`. |
| `fleet_recovery_key_conflict` | Boolean: verified peers report different key ids. |
| `vault_opened_at_ms` | Unix milliseconds when this daemon opened its store; stable until the vault reopens. |

Both file times are read from the same snapshot. They record that a file was
sealed for the kept key, not that it was saved. The desktop's `recovery_key_id`
is the readable kept key, while the offline `ck auth status` read reports the
last kept id from the audit log without opening the key.

**Discard an unfinished change.** Send
`{"method":"recovery.key_change_discard","params":{}}`. After admission and
parameter validation, the vault checks for a pending row. If present, it asks
the supervisor for the same `operator.confirm` as prepare, with summary
`Discard the unfinished recovery key change`. After confirmation, it
takes the recovery change lock and checks the store lease. It restores the
wrap for the confirmed key if it can open that key. The pending deletion and
`recovery_key_change_discarded` audit row (actor `operator_app:alfonso-desktop`)
commit together. No new key is created. If the pending row has already gone
after approval, nothing is changed and the operation still succeeds. The reply
is the same object as status, read after repair.

| Code | Class | Operation | What the app does |
|---|---|---|---|
| `operator_carrier_required` | classless route `Error` | Status, Discard | Retry from the trusted Alfonso desktop route. |
| `not_found` | `permanent` | Status, Discard | Retry on a live route without `enrollment_token`. |
| `invalid_params` | `permanent` | Status, Discard | Retry with exactly `{}`. |
| `store_error` | `transient` | Status | Retry after the read failure clears. |
| `no_recovery_change` | `permanent` | Discard | Resolve by reading status; there is no pending change to discard. |
| `approval_declined` | `permanent` | Discard | Resolve by leaving the change untouched; show `reason` and respect `retry_after_ms` if present. |
| `approval_unavailable` | `transient` | Discard | Retry after approval is available; show `reason`. |
| `recovery_change_unfinished` | `transient` | Discard | Resolve by reading status from the current vault process; this process lost its writer lease. |
| `store_error` | `transient` | Discard | Resolve by reading status before retrying; the discard may already have committed. |

Pinned frame bodies: [recovery-status-desktop-v1](../crates/credentials-module/tests/fixtures/recovery-status-desktop-v1/).

## 19d. Phone passkey recovery files (`recovery.passkey_seal_phone`)

A single or home vault can file a card in Cingulate to make the same passkey
recovery file as § 19b. A paired Alfonso phone, paired Alfonso Desktop, or the
Alfonso Desktop on the vault's own computer can answer. The approver submits a
signed, encrypted PRF output and receives the file bytes. The vault does not
send recovery words or a plaintext PRF output in either direction.

**Statement and filing.** The decoded statement is canonical JSON with sorted
keys and no whitespace. The decoder requires every member, rejects unknown
members or non-canonical bytes, and caps the decoded statement at 4,096 bytes.

| Member | Value |
|---|---|
| `v` | `ck-vault-recovery-passkey-statement/v1` |
| `request_id` | 32 lowercase hex characters |
| `computer` | `fed-computer:` and 32 lowercase hex characters, from the `self` member of `callosum.paired_devices_read`. The phone and Cingulate look up the name; it is not in the statement. |
| `recovery_key_id` | Non-empty id of the vault's confirmed recovery key |
| `rp_id` | `recovery.cortexkit.io` |
| `prf_input_b64url` | 32 bytes, encoded as 43 unpadded base64url characters |
| `kem` | `ML-KEM-768` |
| `kem_public_b64url` | 1,184-byte encapsulation key, unpadded base64url |
| `issued_at_ms` | Unix wall-clock milliseconds, a JSON integer in 0 through 2^53−1 |
| `expires_at_ms` | JSON integer, exactly `issued_at_ms` + 600,000 |

The vault sends `consent.request` with
`{"kind":"vault_recovery_passkey","vault_recovery_passkey":{"statement_b64url":"<unpadded base64url>"}}`.
It uses the returned `elicitation_id` for withdrawals and expired tombstones.
The statement hash is SHA-256 of the decoded canonical JSON bytes, not of the
base64url text. A `vault_recovery_passkey` decline in `consent.answers` settles
only a pending request matching those statement bytes by SHA-256. An expired
bodiless tombstone settles only a pending request with that elicitation id.
An allow record does not seal a file; only the seal operation does that.

**Envelope and request.** Send `recovery.passkey_seal_phone` as a route
`Request` with `method` and `params`. The operation is `Mutate`, with no grant
selector. The vault serves it on an admitted `fed-phone:<fingerprint>` or
`fed-app:<fingerprint>` route, or on this computer's trusted local desktop
route: an unscoped `Direct` bind stamped `operator_app: alfonso-desktop` by the
daemon (§ 20), not by the caller.
The five required params below are unpadded base64url; no others are accepted.

| Param | Decoded bytes |
|---|---|
| `envelope_b64url` | 1–1,024; canonical JSON as below |
| `signature_b64url` | 1–256 before verification; [approval signature](#secretphone_keys_register) over the canonical envelope bytes |
| `credential_id_b64url` | 1–1,023; passkey credential id |
| `kem_ciphertext_b64url` | Exactly 1,088; ML-KEM-768 ciphertext |
| `sealed_prf_b64url` | Exactly 72; 24-byte nonce followed by 48-byte XChaCha20-Poly1305 output (ciphertext and tag) |

The envelope uses canonical JSON with sorted keys and no whitespace. Every
member is required and unknown members are refused:

| Member | Value |
|---|---|
| `v` | `ck-vault-recovery-passkey-envelope/v1` |
| `decision` | `allow` |
| `device_fingerprint` | Paired: the 32 lowercase hex characters of the route identity without the `fed-phone:` or `fed-app:` prefix. Local desktop: 64 lowercase hex characters, the SHA-256 of the registered public key's decoded SEC1 or DER bytes. |
| `request_id` | 32 lowercase hex characters, from the statement |
| `statement_sha256` | 64 lowercase hex characters |
| `payload_sha256` | 64 lowercase hex characters: SHA-256 of `u16be(len(credential_id)) \|\| credential_id \|\| kem_ciphertext \|\| sealed_prf`, using the decoded bytes |
| `issued_at_ms` | Unix wall-clock milliseconds, a JSON integer in 0 through 2^53−1 |

**The computer that asks.** The approver compares the statement's `computer` with the
`fed-computer:` id of the computer whose card it is. It takes that id from its own
connection to that computer, never from the card. When they differ it doesn't invoke the
passkey, and the person can only decline. Otherwise a paired computer could file a card that names
another one with a one-time key of its own, and would receive the PRF output that
opens the other computer's recovery file.

**Transport.** The approver derives a computer-bound input before invoking the
passkey. Pass the derived 32 bytes as WebAuthn PRF `eval.first`, never the raw
statement input:

```text
SHA-256(ASCII("ck-recovery-passkey-phone-prf/v1") || 0x00 || ASCII(computer) || 0x00 || BASE64URL_DECODE(prf_input_b64url))
```

Use the statement's `computer` exactly as written (`fed-computer:` followed by
32 lowercase hex characters) and the 32 decoded `prf_input_b64url` bytes. The
vault writes the same derived input into the phone-sealed file's PRF-input
header field; any opener still uses the header bytes directly as `eval.first`.
The separate desktop sealing operation (§ 19b) still writes its raw random input.

Encapsulate to the statement's ML-KEM-768 public key. From the
shared secret derive a 32-byte transport key with HKDF-SHA256. The salt is the
32 raw bytes of the statement SHA-256; the info is the ASCII string
`claustrum/passkey-phone-transport/v1`. Seal the 32-byte PRF output with
XChaCha20-Poly1305; the associated data is the raw statement hash followed by
the raw credential id. Sign after forming the transport payload, so the
envelope binds all three payload members.

A compromised computer that shares the passkey through iCloud Keychain can
still drive its own desktop app (§ 19b). The phone binding does not cover that
case.

**Admission, claim and replay.** For paired routes, the vault requires a
production peer build on phones, refuses bearer params (`handle`,
`enrollment_token`), checks all param encodings and lengths, then looks up the
current pairing. It refuses an unpaired caller before checking secret-home role,
and checks that role before looking up the approval key for this fingerprint
and pairing. An app's stored key must match the current Callosum proof.

For the local desktop, the vault checks the daemon stamp before decoding
params, then checks the same exact params and the same Single or Home role.
It uses [this computer's registered desktop key](#this-computers-desktop-fleet-key)
from `fleet.desktop_key_register` (`fleet.desktop_key_status` to check and
`fleet.desktop_key_remove` to remove). It does not look up a pairing or ask for
another desktop confirmation. The key is either an uncompressed 65-byte P-256
SEC1 point or 294-byte RSA-2048 SPKI DER. The envelope fingerprint uses the
same full SHA-256 digest as the paired desktop's approval-key proof, not a
paired route identity. Without a registered key the seal refuses with
`phone_not_registered`, including after removal and on replay.

On all routes the vault verifies the envelope and signature and compares the
payload hash before looking up the request. An absent request returns
`request_unknown` even if the envelope's time is out of window. A pending
request requires the matching statement hash,
an issue time within 120,000 ms of the vault's clock (inclusive), and
`statement.issued_at_ms <= envelope.issued_at_ms < statement.expires_at_ms`.
A refusal before claiming leaves a pending request usable.

The claim is atomic. An identical resend (same canonical envelope bytes and
payload; the valid signature may differ) returns `request_in_progress` while
sealing, or the original reply bytes once sealed, even outside the issue
window. Any other seal for a non-pending request is `request_unknown`. After
claiming, the vault decapsulates and opens the PRF output, checks the confirmed
recovery key again under the recovery change lock, and seals the existing § 19b
file format. Success is `{"result":{"file_b64url":"…","file_name":"…","recovery_key_id":"…"}}`.
It appends one `recovery_key_passkey_exported` audit row with actor
`fed-phone:<device fingerprint>`, `fed-app:<device fingerprint>`, or
`operator_app:alfonso-desktop` on the local route. A resend creates neither
another file nor another audit row. A refusal after claiming ends the request
as `failed`.

**Seal refusals.** Classified refusals are `Response` bodies wrapped in
`result` with `error.{code,class}`; the role refusals may also name a
`remedy_member`. A route `Error` is not wrapped in `result`.

| Code | Class | Cause |
|---|---|---|
| `operator_carrier_required` | classless route Error | Caller has neither a paired approver carrier nor the daemon's trusted local desktop stamp. |
| `not_found` | `permanent` | Route is not admitted for this operation. |
| `phone_not_attested` | `permanent` | Phone build is not production. |
| `invalid_params` | classless transport Error | Bearer params, wrong members, bad base64url or a decoded length outside the table. |
| `pairing_unavailable` | `transient` | Pairing lookup or phone admission could not finish. |
| `phone_not_registered` | `permanent` | Caller has no current pairing or no approval key registered for it, or this computer's local desktop key is absent. |
| `approval_key_unproven` | `permanent` | The stored approval key of an app, or of a phone whose row says `attested_by: "android_key"`, lacks matching Callosum proof. |
| `secret_home_elsewhere` | `permanent` | The vault's home is another member, named in `remedy_member`. Never in fleet mode (see "Secret home", fleet mode). |
| `remote_setup_incomplete` | `permanent` | The vault's remote role setup is incomplete; `remedy_member` is present only if known. |
| `approval_invalid` | `permanent` | Invalid envelope or signature, wrong fingerprint, payload hash mismatch, or a pending request's statement hash or issue window did not match. |
| `request_unknown` | `permanent` | No matching pending request or identical resend of a sealing or sealed request. |
| `request_in_progress` | `transient` | This exact envelope and payload are already sealing. Resend the same bytes to retrieve the result. |
| `transport_invalid` | `permanent` | Decapsulation or authenticated opening failed, or the plaintext was not exactly 32 bytes. |
| `recovery_change_unfinished` | `transient` | A recovery change is pending. |
| `no_recovery_key` | `permanent` | The confirmed recovery key is gone. |
| `recovery_key_changed` | `permanent` | The confirmed key no longer matches the statement. |
| `recovery_key_unreadable` | `permanent` | The confirmed key cannot be opened. |
| `store_error` | `transient` | A store read, file sealing or audit append failed. |

**Admin operations.** These are signed op bodies sent through `admin.op`,
not direct route methods. Both require the running daemon; offline apply
refuses them as `federation_requires_daemon`. They require no desktop
confirmation and write no store or audit rows.

| `op` | Other members | Success `result` |
|---|---|---|
| `recovery.passkey_phone_request` | `v: 2` only | `{request_id, recovery_key_id, expires_at_ms}` |
| `recovery.passkey_phone_status` | `v: 2`, `request_id` (32 lowercase hex characters) | `{outcome}`; `failed` also includes its `code` |

Request first checks the confirmed key, then the member-mapping and phone
gates and the secret-home role. One Callosum lookup must show the vault's own
computer id and at least one currently paired phone or app with a registered
approval key. An app's key must still match its Callosum proof. The first
eligible row is enough to file one card; the request is not bound to that row
and any eligible paired or trusted local desktop approver can answer it. A
registered local desktop key does not replace the pairing requirement for filing.
An absolute 10,000 ms deadline includes every read, lookup and filing. The
recovery key and role refusals above also apply to request. It can also return
`phone_unavailable` (gates, lookup or no eligible paired approver),
`computer_unavailable` (no usable `self`), `card_unavailable` (filing failure
or deadline), `request_busy` (no room), or `store_error` (including a randomness
failure or id collision); these five refusals are transient.

Status makes no store or outbound call. Outcomes are `pending`, `sealing`,
`sealed`, `declined`, `expired`, and `failed`. `sealed` means the vault sealed the
file and stored the reply in memory, not that the phone saved the file in Files.
Status refuses an incorrect id shape as `invalid_params` and an absent id as
`request_unknown` (both permanent).
Admin refusals are `admin_refused` route errors with a reason beginning
`<code>/<class>`.

A fifth in-flight filing is refused without eviction. With four open requests,
a new request evicts the oldest `pending` request as `failed`/`request_replaced`;
if all four are `sealing`, it is refused. A pending request expires at 600,000 ms
on the monotonic clock. Final records are retained for 600,000 ms after
settlement, with at most four prunable finals. Filings that have not returned
are not pruned. All requests are lost on restart.

Only the Cingulate task sends owed withdrawals after claim, deadline or
eviction; a status poll itself does not send one. If a final record is pruned
with a withdrawal still owed, its known elicitation id can stay queued for
600,000 ms, with a cap of 16 ids. An unconfirmed withdrawal is retried while
the id is still tracked.

Pinned frame bodies and a seed-based ML-KEM transport example:
[recovery-passkey-phone-v2](../crates/credentials-module/tests/fixtures/recovery-passkey-phone-v2/)
for the paired route, with the local desktop request, success and refusals in
[recovery-passkey-phone-v3](../crates/credentials-module/tests/fixtures/recovery-passkey-phone-v3/).
[recovery-passkey-phone-android-v1](../crates/credentials-module/tests/fixtures/recovery-passkey-phone-android-v1/)
records a paired phone whose row says `attested_by: "android_key"`: sealed, refused with
`approval_key_unproven` because the row names another key, and refused with
`phone_not_registered`. The Rust crate
[`cortexkit-recovery-file`](../crates/recovery-file/) decodes the statement, makes the
transport payload and the envelope, and opens the file. It ships a copy of all three sets.

## 19e. Desktop recovery-key import (`recovery.key_import`)

With the vault running, Alfonso's **Sign-ins & keys** can import the recovery
key kept by the person's other computers. The app offers import when
`recovery.status` (§ 19c) shows a non-null `fleet_recovery_key_id` different
from `recovery_key_id` and `fleet_recovery_key_conflict: false`. A null local
id can mean either no key or an unreadable kept key. The vault does not
enforce that display rule or fetch the key from a peer. The person supplies
the key, and the app supplies the id it expects.

**Admission and frames.** As in § 19c, the daemon must have stamped the route
`operator_app: alfonso-desktop` on a `Direct` bind with no Callosum identity,
scope or federated scope (§ 20). Other routes get the classless
`operator_carrier_required` route `Error` before parameter decoding. A
captured bind that does not match the channel and live epoch, or a request
that carries `enrollment_token` (even `null`), gets the uniform `not_found`.
Send a route `Request` body with `method: "recovery.key_import"` and `params`.
Success and classified refusals are `Response` bodies wrapped in `result`;
refusals use `result.error.{code, class}` (including `invalid_params`) and
never echo secret inputs. Approval refusals can carry extra fields as below.
The vault drops a reply if its route's epoch has retired by delivery time.

**Params.** Supply `expect_id` (32 lowercase hex characters) and exactly one
of these sources. No other members are accepted.

| Source | Members and limits |
|---|---|
| Recovery words | `words`: the 24-word phrase, at most 512 UTF-8 bytes. |
| Password file | `password_file_b64url`: the bytes of a § 19f file, at most 16,384 bytes decoded. `password`: at most 4,096 UTF-8 bytes. |
| Passkey file | `passkey_file_b64url`: the bytes of a § 19b file, at most 16,384 bytes decoded, whether sealed on the desktop (§ 19b) or phone (§ 19d). `prf_output_b64url`: the 32-byte PRF output (43 encoded characters) obtained by passing the file header's PRF-input bytes unchanged as WebAuthn PRF `eval.first`. |

Every `_b64url` member is canonical unpadded RFC 4648 § 5 base64url. The
vault bounds encoded lengths before allocating decode buffers and rejects
padding, non-alphabet characters and nonzero trailing bits.

**Order after admission.**

1. Validate the params, including exact members, encodings and lengths.
   Failure is `invalid_params`.
2. Check for a pending recovery row. If one exists, return
   `recovery_change_unfinished`; a failed read returns `store_error`.
3. Open the source in memory without writing anything:
   - Pass the whole `words` string to the terminal recovery word decoder
     in one call. Its whitespace and case handling is unchanged; extra
     input after the phrase is not ignored.
   - Parse the password file before trying to take the daemon's single
     password KDF permit. If the permit is held, return `recovery_busy`
     without waiting. Otherwise open the file in a blocking task with the
     password's UTF-8 bytes exactly as sent, without stripping line
     terminators. The task holds the permit until the open returns, even if
     the caller goes away, and releases it before any computer check.
   - Parse the passkey file, then open it with the supplied PRF output.

   A file that fails parsing (wrong length, tag or fixed password KDF
   parameters) gives `recovery_file_invalid`. A word-decoding or file-open
   failure gives `recovery_input_invalid`. File authentication cannot tell a
   wrong password or PRF output from altered salt, nonce or ciphertext that
   passed parsing.
4. Compare the opened key's id with `expect_id`; a mismatch gives
   `recovery_key_mismatch`. Never use the unauthenticated passkey file header
   id for this comparison.
5. Under the recovery change lock, check again for a pending row, then read
   the confirmed key's baseline (no key, readable key id, or unreadable row
   digest) and a status snapshot. A pending row gives
   `recovery_change_unfinished`; a failed read gives `store_error`. If the
   readable key already has id `expect_id`, return the snapshot without a
   computer check or a write.
6. On the still-live route, ask the supervisor for `operator.confirm` on
   channel 0, with the summary for the baseline:
   - No key: `Use the recovery key from your other computers`
   - Readable key: `Replace the recovery key with the one from your other computers`
   - Unreadable key: `Replace the unreadable recovery key with the one from your other computers`

   Only `confirmed` proceeds. The approval refusal mapping, including
   `reason` and `retry_after_ms` where present, is the same as desktop
   creation (§ 19c). Refusals at steps 1–5 never ask for confirmation, and
   a refusal at step 6 writes nothing.
7. Schedule the blocking commit task while the route is live. If the epoch
   retires before scheduling, nothing is written; once scheduled, the task
   runs to completion even if the route retires. Under the recovery change lock:
   1. A writer fence the store has observed takes precedence over every
      other commit outcome, including read-only exits, and gives
      `recovery_change_unfinished`. This is the same lease guarantee as
      desktop creation: a change of writer not yet observed by the store
      is not detected, and wrap publication is not itself fenced.
   2. Check again for a pending row; if one exists, return
      `recovery_change_unfinished`. If the expected key is now confirmed,
      skip the write and read status under the lock.
      A failed status read on this path is `store_error`. If the confirmed
      key is different, missing or unreadable, proceed to the baseline
      check; other store read errors give `store_error`.
   3. Recheck the whole step-5 baseline, including the digest for an
      unreadable row. If it changed, return `recovery_key_changed`. Otherwise
      use the desktop creation stage, wrap publication and confirm sequence
      (§ 19c), including one publication retry and heal-and-reread on a
      failed confirm. A failed stage or a heal that shows the key was not
      kept gives `store_error`. If publication fails twice or the post-heal
      read is inconclusive, return `recovery_change_unfinished`. If heal kept
      the key, continue to the status read. Joining records
      `recovery_key_imported`; replacing a readable or unreadable key records
      `recovery_key_replaced`, both with actor `operator_app:alfonso-desktop`.
      Replacement prunes obsolete wraps; a prune failure only logs a warning.
   4. After a successful commit, read status before releasing the lock. A
      read failure here gives `recovery_change_unfinished`, even if the key
      was kept. Both commit success paths require status to show
      `recovery_key_id == expect_id` and `recovery_change_pending: false`;
      anything else gives `recovery_change_unfinished`.
8. Return the snapshot in the `recovery.status` shape (§ 19c). The vault's
   fleet fingerprint publisher can publish the new id without a restart.

**Refusals.**

| Code | Class | What the app does |
|---|---|---|
| `operator_carrier_required` | classless route `Error` | Start from the trusted Alfonso desktop route. |
| `not_found` | `permanent` | Start again on a live route without `enrollment_token`. |
| `invalid_params` | `permanent` | Correct the params before resending. |
| `recovery_change_unfinished` | `transient` | Read status on the current vault process. If a change is pending, let restart heal it; offer Discard (§ 19c) if it remains pending. Resend according to the rule below. |
| `recovery_file_invalid` | `permanent` | Ask for a valid file of the selected type. |
| `recovery_input_invalid` | `permanent` | Ask for the correct words, password or recovery passkey; an altered file may need to be replaced. |
| `recovery_busy` | `transient` | Retry later with backoff on a live route, without waiting for any other call's reply. |
| `recovery_key_mismatch` | `permanent` | Ask for the key matching the expected id; do not silently accept the supplied key instead. |
| `recovery_key_changed` | `permanent` | Refresh status and start over against the vault's current recovery state. |
| `approval_declined` | `permanent` | Stop the flow and show `reason`; respect `retry_after_ms` if present. |
| `approval_unavailable` | `transient` | Show `reason` and offer to retry when approval is available. |
| `store_error` | `transient` | Offer to resend after the failure clears. The supervisor rejecting the check as invalid or not permitted also maps to `store_error`. |

**Resend.** Resending is a state-based no-op only if the expected key is
confirmed and there is no pending row (step 5). It is not request
deduplication: the store's state, not the earlier reply, decides what happens.
While a change is pending, steps 2 and 5 refuse with
`recovery_change_unfinished` until a restart heals the change or it is
discarded. If a different key or an unreadable row is confirmed, a resend
requires a new confirmation to replace it. The app may resend after
`store_error`, `recovery_change_unfinished` or `recovery_busy`. A busy refusal
asked no computer check and wrote nothing; any route may hold the permit,
and the retry starts again at step 1 without waiting for another reply.

Pinned frame bodies:
[recovery-import-desktop-v1](../crates/credentials-module/tests/fixtures/recovery-import-desktop-v1/).

## 19f. Desktop password recovery files (`recovery.password_file_create`)

This operation is `Mutate`, with no grant selector. It uses the desktop
admission, route lifetime and framing in § 19c, including the classless
`operator_carrier_required` route `Error` before decoding and in-result
`not_found` on a mismatched bind. `invalid_params` is also in `result.error`.
Only the channels and epochs of live routes can start a kept-key export.

**Password file.** Send exactly `{"password":"…"}` for the kept key or add
`create_request_id` (prepare's `request_id`, 32 lowercase hex characters) for
a key being created. An explicit `null` is invalid. The password must have at
least 12 Unicode scalar values and at most 1,024 UTF-8 bytes. The vault uses
those bytes as sent. Treat the password as a secret.

1. Validate the params. For a kept-key request, then check for a pending
   change, a confirmed key and whether it opens.
2. Take the shared password key derivation permit without waiting. A busy
   refusal comes before any `operator.confirm` check. The permit stays held
   through the check, if any, and the blocking seal. After hand-off, a closed
   route does not release the permit early.
3. For the kept key, ask for `operator.confirm` as in § 19c, with `summary`
   exactly `Make a password-protected file of the recovery key`.
   Before sealing, check that the route is still live. Under the recovery
   change lock, recheck for a pending change and the same readable kept key.
   Seal the file and commit `recovery_key_exported` before returning it.
4. For a create request, skip `operator.confirm`. Check the request and its
   file cap before sealing, and again before recording the file. If confirm
   takes the request first, return `request_unknown` and no file. A failed
   seal records nothing and leaves the request confirmable. No audit row is
   written until confirm keeps the key (§ 19c).

Success is `{file_b64url, file_name, recovery_key_id}` in `result`.
`file_b64url` is the complete `ck-recovery-export/v1` file, encoded as canonical
unpadded base64url. The suggested name is
`cortexkit-recovery-<first 8 hex of recovery_key_id>-password.ckrec`. The vault
does not save the file. Save it before confirming a create request. Files
from both paths open with the existing password import and recovery readers.

The kept-key export audit row has actor `operator_app:alfonso-desktop`, the
key id as `payload_hash`, and the `AdminWrite` alarm. A route that retires
before hand-off cannot write a row. A handed-off worker can finish after the
route closes, but the reply is dropped.

| Code | Class | Meaning |
|---|---|---|
| `invalid_params` | `permanent` | The parameter object or one of its members is invalid. |
| `not_found` | `permanent` | The captured bind did not admit the request. |
| `password_rejected` | `permanent` | The password is outside the scalar or byte bounds. |
| `recovery_busy` | `transient` | Another operation holds the password key derivation permit. |
| `recovery_change_unfinished` | `transient` | A pending recovery key change exists. |
| `no_recovery_key` | `permanent` | No confirmed key is kept. |
| `recovery_key_unreadable` | `permanent` | The confirmed key cannot be opened. |
| `recovery_key_changed` | `permanent` | The kept key changed after the check was requested. |
| `request_unknown` | `permanent` | No matching open create request on this surface. |
| `file_limit_reached` | `permanent` | The create request has already recorded eight files. |
| `approval_declined` | `permanent` | The check was declined; see `reason` and, for backoff, `retry_after_ms` when present. |
| `approval_unavailable` | `transient` | The check was unavailable; see `reason`. |
| `store_error` | `transient` | The read, seal or audit append failed, or the supervisor refused the vault's check request as invalid or not permitted. |

When no confirmer is attached, an operation that needs a check refuses with
`approval_unavailable` and `reason: "unsupported_platform"`. Attachment is
determined by whether the daemon's hello ack offers `operator.confirm`, not
by platform. When the supervisor answers `operator_presence_unavailable`,
its reason is passed through (for example `no_presence`,
`operator_prompt_setup_required`, `unsupported_platform`, `provider_error` or
`root_user`). Neither refusal affects an open create request's ability to make
files and confirm without another check.

Pinned frame bodies and a test-only password file:
[recovery-file-choice-v1](../crates/credentials-module/tests/fixtures/recovery-file-choice-v1/).

## 19g. Authenticated admin recovery operations

Send these signed `AdminOpBody` objects through `admin.op`, not as direct route
methods or through `operator.op`. Use `v: 2` for all three.

| `op` | Other members | Success `result` |
|---|---|---|
| `recovery.key_create_prepare` | `replace` (boolean) | `{request_id, words, recovery_key_id, expires_at_ms}`, and `fleet_recovery_key_id` as in § 19c |
| `recovery.password_file_create` | `password` (string), optional `create_request_id` (32 lowercase hex characters) | `{file_b64url, file_name, recovery_key_id}` |
| `recovery.key_create_confirm` | `request_id` and `recovery_key_id` (both 32 lowercase hex characters) | `{recovery_key_id}` |

The bodies are closed: unknown members and an explicit `create_request_id:
null` fail decoding. The usual gates still apply: MAC, nonce, challenge,
size, decoding, and schema version. Those refusals keep their existing text;
an unsupported schema version is not an unknown variant. Only direct admin
admission can run these bodies; exempt operator admission refuses them as
`operator_op_not_allowed` before a recovery request is touched. There are no
admin equivalents of desktop passkey prepare and seal. See § 19d for the
separate phone request and status ops.

The operations share the checks, limits, replies and client save/confirm rule
of §§ 19c and 19f. Use prepare's `request_id` as `create_request_id` for a file
and as `request_id` for confirm. An admin create request cannot be used from
the desktop surface, nor the reverse. Prepare and kept-key password export
ask for `operator.confirm` even at Open safety, without an approval
preview. A file bound to create and its confirm ask no additional check.
Audit rows from these ops have actor `route-admin` and alarm `AdminWrite`.

Classified refusals are **route `Error` frames**, not success results. The
outer `code` is `admin_refused` and the `message` is `code/class` or
`code/class: detail`, using the recovery codes and classes in §§ 19c and 19f
as the message prefix. For example, a decline is
`approval_declined/permanent: reason=person` or
`approval_declined/permanent: reason=backoff`; an unavailable check is
`approval_unavailable/transient: reason=<reason>` (including `route_closed`
when the route is no longer live). Desktop admission errors do not apply to
these admin ops.

**Read status for the outcome.** The `v: 1` `admin.status` result optionally
includes `recovery_key_id` (32 lowercase hex characters or `null`),
`recovery_change_pending` (boolean), and `recovery_key_unreadable` (boolean).
They come from the same live recovery snapshot used by desktop
`recovery.status` and are omitted together when it is unavailable. Omission
is not evidence that no key is kept. To settle confirm use status from the
vault that received it, not a local store read, and apply the single-confirm
and discard rules in § 19c.

## 19h. Authenticated admin sync operations

These bodies go through the signed `admin.op` challenge, not through
`operator.op`. Neither widens terminal access. Both use `v: 1`.

| `op` | Other members | Success `result` |
|---|---|---|
| `admin.sync_resolve` | `id`, `keep`, optional `candidates` (`{item_id, version}` pairs) as on desktop `sync.resolve` | `{"status":"resolved"}` |
| `admin.sync_clear_condition` | `peer` (32 lowercase hex fingerprint), `reason` (`handover_unavailable` only) | `{"cleared":true}` or `{"cleared":false}` if already inactive or absent |

Malformed selectors, item ids, candidate arrays, fingerprints and reasons are
`invalid_params` permanent admin refusals. A stale or wrong-name pick, or a
changed candidate id or version, is `not_found` permanent.
Acknowledgment clears the current hand-over condition but keeps its counter
and does not clear an unreadable retained list.

## 20. `operator.op` — desktop vault operations

The vault reads `RouteBindPeer.operator_app` (`operator-app/v1`). Its desktop
operations require `operator_app: alfonso-desktop`, stamped by the daemon after
verifying the app's code signature. The caller cannot supply the stamp in params.
This applies to `operator.op`, `operator.request`, `operator.request_status`,
the passkey and desktop recovery-key methods, all `login.*` methods,
`enrollment.list`, `sync.resolve`, connectors, desktop Secrets page methods, and desktop
approvals (with or without device-key signatures). Where a method also serves a phone or
`reserved:cingulate`, that route's rules still apply.

A caller without a required carrier receives a route `Error` with no `class`:

```json
{"code":"operator_carrier_required","message":"This operation needs the Alfonso desktop app on a route the daemon trusts."}
```

This refusal precedes parameter validation and any lookup. It is the same for
all requests regardless of IDs or vault state. `operator.op`, the login session
methods and the access request and status methods require a live, unscoped
`Direct` bind with no Callosum identity. Once admitted, a request bearing
`enrollment_token` still gets the uniform `not_found` response. An unknown
method still gets `unknown_method`.

Send one `AdminOpBody` object as `params`, with no outer op envelope or
master-key proof. For example: `{"op":"admin.status","v":1}`. The usual admin
serialized body cap (1 MiB) applies. The complete allow-list is:

| `op` | `v` | Other params |
|---|---|---|
| `admin.status` | 1 | — |
| `admin.remove` | 1 | `id`, `items` for a synced name |
| `admin.logout` | 1 | `id` |
| `admin.reactivate` | 1 | `id` |
| `admin.set_plan` | 2 | `credential_id`, optional `plan_tier`, optional `since_ms`, `items?` |
| `admin.set_charge_basis` | 2 | `credential_id`, `charge_basis` (value or `null`), `incarnation?`, `items?` |
| `admin.set_charge_basis` | 3 | `credential_id`, `charge_basis` (value or `null`), `allowance?`, `incarnation?`, `items?` |
| `admin.set_providers` | 2 | `credential_id`, `mode`, `provider_ids`, `items` for a synced name |
| `admin.set_category` | 2 | `credential_id`, `mode`, `categories`, `items` for a synced name |
| `admin.clear_condition` | 1 | `credential_id` |
| `admin.lost_login_drop` | 1 | `credential_id` |
| `admin.grant_revoke_v2` | 2 | `principal_kind`, `principal_id`, `selector_kind`, `selector`, `operation` |
| `admin.enroll_deny` | 2 | `request_id` |
| `admin.enroll_revoke` | 2 | `name` |
| `admin.secret_put` | 2, 3 | `kind`, `name`, `material_b64url`, and the same scope fields as `ck auth secret put`; v3 adds `this_computer_only?` |
| `admin.secret_revoke_grant` | 2 | `grant_id` or `shown: {grant_id, computer, record_digest}` (not both) |
| `admin.set_this_computer_only` | 2 | `credential_id`, `this_computer_only`, `incarnation?`, `items?`; v1 is refused with `operator_op_not_allowed` |
| `admin.secret_set_this_computer_only` | 1 | `name`, `this_computer_only`, `incarnation?`, `items?` |
| `admin.login_move` | 2 | `credential_id`, `to` (a member id, or a computer's name), `drop_handles?` |
| `admin.login_move_cancel` | 2 | `credential_id` |

All other decoded bodies are refused before dispatch, including enrollment
approval, grant creation, the legacy grant revoke, and `admin.secret_delete`.
To delete, the desktop must request and approve a `secret.delete` statement.
This method does not
dispatch raw `permissions.list` or `permissions.revoke` bodies. It neither
changes `admin.op` nor waives that method's master-key proof.

`admin.secret_put` on the trusted desktop uses the same apply as `ck auth secret put`:
the same name and scope validation, multi-host, Basic sign-in and local-program
settings, and home-vault requirement. A single-site login uses `kind: "site_login"`
and `origin`. A sudo password uses `kind: "local_program"`, `program: "sudo"`,
`use: "sudo_password"` and `targets` (for example, `[{"user":"root"}]`).
`material_b64url` is unpadded base64url of the deposit plaintext, framed as in
[§ 15, Binary byte layouts](#binary-byte-layouts). For a login, the fields after
the tag are username, password and the `otpauth` URI (zero length if absent).
For sudo, the only field after the tag is the UTF-8 password. The request
material is never included in diagnostics or replies.
A new service key is checked after request shape, scope, home, mode and feature
settings, but before `name_exists`. `operator.op` returns the same
`secret_key_unusable` object as [`secret.deposit`](#secretdeposit); an empty key
still returns `invalid_credential_id`. The authenticated `admin.op` carrier keeps
its `admin_refused` Error frame, with `secret_key_unusable/permanent: reason=<reason>`
in `message` and a ` min_length=16` suffix only for `too_short`.

<a id="adminsecret_revoke_grant-shown-form"></a>**`admin.secret_revoke_grant`: shown form.**

The plain v2 body `{"op":"admin.secret_revoke_grant","v":2,"grant_id":"…"}` is unchanged.
It uses the same apply as `ck auth secret revoke --grant-id <id>` and leaves the secret
in place. For a row from `shown_grants`, send `op` and `v: 2` with just
`shown: {grant_id, computer, record_digest}` instead. There is no outer `grant_id` in
this form. `grant_id` is exactly 32 lowercase hex digits (not a ULID), `computer` is
`fed-computer:` followed by exactly 32 lowercase hex digits, and `record_digest` is
exactly 64 lowercase hex digits. Use the values from the reviewed row; missing, null,
extra, or duplicate fields and any other format are invalid. Do not retry as a plain ID
if the vault does not accept the shown form.

Authenticated `admin.op` and trusted Desktop `operator.op` both keep the plain route's
admission rules. Submitting the exact reviewed reference is the operator's choice;
there is no new confirmation prompt. The running vault uses fresh status for the whole
group of retained versions and then reads the current pairing, as for the phone form.
It checks that the same route is still live before handing off the write. The writer
rechecks the candidate and the group before queueing a fleet-wide cancellation of the
ID, not of just the specified digest. There is no offline apply for this form.

Both carriers wrap `{"outcome":"revoked"}` or `{"outcome":"not_found"}` in `result`.
`revoked` means removal has started or was already open, not that the target has stopped
serving. `not_found` means this attempt started nothing. For unavailable evidence or a
transient conflict, `operator.op` returns
`{"result":{"error":{"code":"callosum_unavailable","class":"transient","message":"The vault refused the operation."}}}`.
`admin.op` returns an Error frame with
`{"code":"admin_refused","message":"callosum_unavailable/transient"}`.
These explicit refusals also mean this attempt started nothing. A reply lost after hand-off
is not a refusal: removal may have started. Other route admission and store errors are unchanged.

Both `ck auth secret list` and `ck auth secret grants` print the shown row as a remote
report, with a `shown:<fingerprint>:<grant-id>:<digest>` reference only when `can_revoke`
is true. Run `ck auth secret revoke --grant-id <reference>` with the entire reference. The CLI adds
the `fed-computer:` prefix to the fingerprint and sends the nested v2 form. It reports
`revoked` as removal started and exits unsuccessfully for `not_found` or a transient
refusal. It does not go offline, fall back to a plain ID or treat a lost reply as proof
that nothing started. A row disappearing, even with no other rows shown, does not prove
that its target stopped serving.

`admin.set_category` changes the groups of a saved key. `mode` is `set`, `add` or `remove`,
as on `admin.set_providers`, and a synced name needs the same reviewed `items`. At Careful
and Locked, a change that lets a program use the key it couldn't use before asks first, with
the same `operator.confirm` as below:
`Add <credential-id> to the group "Embedding model keys". <program> can then read it`, or
`<n> programs can then read it`. The group names are the category labels that
`permissions.list` shows; a group without a label is shown as it is. A change that takes a group away never asks, and neither does a group that no
program may use. A missing or outdated `items` is refused before the question. The result is
`{"category_changed": <bool>}`. The question is the same for `admin.op`.

The two [this-computer-only setters](#adminset_this_computer_only) and
`admin.set_charge_basis` are prepared exactly as on `admin.op`: the same target
and reviewed-set refusals before any prompt, the same `operator.confirm` prompt
at Careful and Locked (for example,
`Stop syncing <credential-id> and delete it from all other computers` when the
name has live sync items), and the same recheck in the write's transaction.
Clearing a mark also uses the same prompt as on `admin.op`.
A declined prompt answers `approval_declined/permanent` and an unavailable one
`approval_unavailable/transient`, with nothing changed. `admin.secret_put` v3 is
applied like v2 and only marks a create. Recorded Desktop samples of these
operations and of the listings' `this_computer_only` member are in
`crates/credentials-module/tests/fixtures/this-computer-only-desktop-v1/`.

Unlike a phone deposit, `admin.secret_put` has no deposit ID. If `operator.op` returns
`store_error` or its reply is lost, the save may have committed. Refresh the list instead
of automatically sending another write. A matching name alone cannot confirm the save.

Offer the move only when the vault that holds the login declares `login-move/v1` in
`capabilities.provides`. That vault checks the destination before asking the person.
The capability signals support for moving and cancelling, not permission to move a login.

`admin.login_move` lets another computer
[hold a login](#moving-a-login-to-another-computer-federationlogin_move_), and renew it, from now on, and
`admin.login_move_cancel` stops that. Both work the same on `admin.op`, where a refusal is
the text `<code>/<class>: <message>`. A name is compared without regard to case. The vault
checks everything it can, including the other vault's `login_move_ready`, before it asks. At
Careful and Locked it then asks with `operator.confirm`:
`Let <computer> renew the sign-in <name> from now on?`, with `hold` instead of `renew` for a
login that can't be renewed. Asking again for the same computer
goes on with the open move. The result is `{move_id, credential_id, to, state, code?}`:

| `state` | Meaning |
|---|---|
| `moved` | The other computer holds the login. This is also the answer to a cancel that came too late. |
| `moving` | On its way. `code` says why the last attempt didn't finish. The vault goes on by itself. |
| `cancelled` | It stays here. |
| `replaced` | A new sign-in took its place meanwhile, which stays here. |

Cancellation shares one ten-second budget between waiting for an attempt in progress and
contacting the other computer. Until the first send the vault can cancel locally. After a
send, no answer means `moving` with `code: "home_unreachable"`, not a confirmed stop.

| Refusal | Class | Meaning |
|---|---|---|
| `computer_not_found`, `computer_name_ambiguous` | permanent | No computer has that name, or several have. |
| `member_not_paired` | permanent | Not connected in Connected Devices. |
| `login_move_own_sharing_off`, `login_move_sharing_off` | permanent | This computer, or the other one, doesn't share its sign-ins. |
| `vault_update_needed` | permanent | The other vault is too old. |
| `home_unreachable`, `callosum_unavailable` | transient | The other computer, or Connected Devices, didn't answer. |
| `login_not_movable` | permanent | Not a sign-in that can move: a saved key or a GitHub App. |
| `needs_reauth` | auth_required | The sign-in is over, or the result of its last renewal is unknown. Sign in again first. |
| `manage_home_elsewhere` | permanent | Another computer holds it already. |
| `credential_moving` | transient | It is on its way to a different computer. |
| `login_move_handles_exist` | permanent | Program handles read it. `drop_handles: true` ends them with the move. |
| `login_move_not_found` | permanent | Nothing to cancel. |

The other refusals of `login_move_ready` are passed on unchanged.

Allowed bodies operate vault-wide as on `admin.op`, without an ownership filter.
An operation keeps its normal credential-kind checks. `admin.status` returns the full inventory. Success is
the corresponding `admin.op` result, under `Response.result`. Mutations use the
existing audit chain and the actor `operator_app:alfonso-desktop`. An epoch
change before the store-worker hand-off prevents a write. After the hand-off
the mutation can commit, but no reply is delivered to the new epoch.

On this route, `admin.remove` permanently removes a stored sign-in only after
Verify it's you (Touch ID, Windows Hello or a password). Missing
or protected ids keep their normal refusals without prompting. For an existing,
removable id, the vault asks the daemon on the request's channel and epoch with
`kind: "operation"` and `operation: "admin.remove"`. It shows:
`Delete the sign-in <credential id>. This can't be undone.` If the id cannot fit
in a plain, single-line summary of at most 200 Unicode scalars, the vault uses
`Delete a stored sign-in. This can't be undone.`
When `items` is supplied, both prompts add `from all your computers` to the
deletion sentence.

`admin.lost_login_drop` takes an entry out of [`lost_logins`](#logins-that-have-no-row) on this
computer. `credential_id` is the entry's `id`, and the answer is `{"dropped": true}`. It never
deletes a login, so it asks for no Verify it's you. If a login has the id again by then, or if
there is no such entry, the answer is `not_found` (`permanent`). `admin.op` takes it, too.

The final write checks the set again in its transaction.

| Refusal | Class | Reason |
|---|---|---|
| `approval_declined` | `permanent` | `person`, `backoff` (with `retry_after_ms` when applicable), `route_closed`, `caller_cancelled`, or `module_closed` |
| `approval_unavailable` | `transient` | `no_presence`, `timeout`, `module_limit`, `queue_full`, `queue_wait`, `provider_stuck`, `unsupported_platform`, or `provider_error` |
| `not_found` | `permanent` | The supplied reviewed set for the synced name is no longer current. |
| `statement_outdated` | `permanent` | The request has no `items`, but the name exists and is synced. Nothing is changed and no prompt is shown. |
| `sync_update_needed` | `permanent` | A newer vault changed the synced name; this computer must be updated first. |
| `sync_conflict_unresolved` | `permanent` | Resolve the different live values before applying the change. |

The refusal is under `Response.result.error`. An unavailable client gives
`unsupported_platform`; transport or unexpected replies give `provider_error`
(or `timeout` on deadline). A daemon rejection of the vault's own request as
`operator_summary_invalid` or `operator_request_not_permitted` gives a transient
`store_error`. A confirmation refusal leaves the sign-in, its handles, and its
grants unchanged. There is no setting for this check, and it does not apply to
`ck auth remove` or authenticated `admin.op` requests.

An `admin.status` credential row includes `token_ends_at_ms` only for a local
login that the vault can't renew, with a current end-date row, under the same rule for an id
that names another provider as in [list_scoped](#credentiallist_scoped). The same result carries `token_ends_soon`
and `token_ends_soon_ids` alongside the existing health fields when the count is
positive. The count and bounded ID sample have the supervisor [health](#6-health)
semantics above. At zero, both keys are omitted from `admin.status` (unlike the
supervisor metrics).

### `operator.op` failure mapping

For decoded, allowed bodies, the following store-error rules apply in order.
The operator `Errors` table below defines the message independently of the
class. No internal diagnostic, `Display` text or `admin_refused` text is sent.

1. `SecretKeyUnusable` returns `secret_key_unusable`/`permanent` with `reason`
   and, for `too_short` only, `min_length` instead of `message`. Otherwise,
   use `StoreOpError::wire_code()` and `wire_class()` if both are defined. These
   codes are `permanent`, except that `ModuleSecret` carries the class defined
   in § 19. The other typed mappings are:

   | `StoreOpError` variant | Code |
   |---|---|
   | `InvalidAgentSsh`, `InvalidDisplayName` | `invalid_params` |
   | `SecretNameExists` | `name_exists` |
   | `SyncChangeStale`, `SyncChangeOutdated`, `SyncUpdateNeeded`, `SyncConflictUnresolved` | `not_found`, `statement_outdated`, `sync_update_needed`, `sync_conflict_unresolved`, respectively. |
   | `DeclaredGrant`, `SettingsGrant` | `declared_grant` |
   | `ConditionHomeOwned`, `SecretSetupIncomplete`, `SecretMultiHostDisabled`, `SecretBasicAuthDisabled`, `SecretLocalProgramsDisabled`, `InvalidCredentialId`, `InvalidCategoryName`, `InvalidServiceName`, `ServiceInProviderCatalog`, `InvalidPlanTier`, `InvalidProviderId`, `InvalidGatewaySettings`, `GatewayFixed`, `KindMismatch`, `InvalidPrincipal`, `EnrollmentNameHasGrants`, `CredentialIdIsRemote`, `CredentialIdIsLocal`, `InvalidMemberId`, `MemberGrantSharingSwitch`, `RemoteRecordHomeWatch`, `TransferKeyReserved`, `FleetKeyReserved`, `BusKeyReserved`, `HubAudienceReserved`, `TransferKeyProtected`, `PolicyRootProtected`, `GitHubAppCompanionProtected`, `PolicyRootExists`, `PolicyRootEstablished`, `PolicyRootAbsent`, `SigningKeyNotFound`, `NotSigningKey` | The variant's snake_case name (including `github_app_companion_protected`). |

2. `Encode` beginning with a recognized `code:` prefix keeps that code and is
   `permanent`. The full prefix list is `federation_requires_daemon`,
   `remote_record`, `invalid_params`, `agent_invalid`, `github_app_agent_exists`,
   `fleet_unnamed`, `machine_id_missing`,
   `policy_identity_agent_mismatch`, `policy_identity_not_active_github_app`,
   `policy_binding_conflict`, `rules_release_unknown`, `not_found`, `stale_base`
   and `policy_unavailable`.

3. Use these direct mappings:

   | `StoreOpError` variant | Code | Class |
   |---|---|---|
   | `NotFound` | `not_found` | `permanent` |
   | `AlreadyExists` | `exists` | `permanent` |
   | `CasMismatch` | `conflict` | `transient` |
   | `Fenced` | `fenced` | `transient` |
   | `Quarantined`, `Decrypt`, `Corrupt` | `corrupt` | `permanent` |
   | `NeedsReauth` | `needs_reauth` | `auth_required` |
   | `ConditionNotAdmitted`, `ConditionStatusRefused`, `ConditionLinkRefused` | The variant's snake_case name. | `permanent` |

4. `Store`, `CorruptVault`, `Encode` without a recognized prefix and a failed
   worker task return `store_error`/`transient`. Other variants not handled
   above (`InvalidDepositGrant`, `DepositCookieNotPermitted`,
   `AccountIdentityMismatch`, `SuppliedIdentityContradictsClaim`,
   `ShortTermBedrockKey`, `SecretHomeElsewhere`, `SecretRemoteSetupIncomplete`,
   `SecretHomeNotEmpty`) use their snake_case names and `permanent`.

#### Errors

After admission, `operator.op` refusals are `Response` frames with
`result.error.{code, class, message}`, except for `secret_key_unusable`, which
has `reason` and an optional `min_length` instead of `message`. The message is fixed plain text. The
class for a store code comes from the mapping above, not from its message.
Codes in the mapper are not necessarily reachable by every allowed body.

| Code | Fixed message |
|---|---|
| `operator_op_not_allowed` (`permanent`) | This operation is not available from the desktop app. |
| `secret_key_unusable` (`permanent`) | No `message`; see the `reason` and `min_length` fields above. |
| `op_version_unsupported` (`permanent`) | This vault does not support that operation version. |
| `invalid_params` (`permanent` for decoding) | The operation parameters are invalid. |
| `invalid_params` (`permanent`, charge allowance) | The allowance is invalid or not permitted for this charge basis and operation version. |
| `not_found` | The requested item was not found. |
| `exists` | The requested item already exists. |
| `conflict` | The item changed before the operation could complete. |
| `sync_update_needed` | This key was changed by a newer CortexKit on another of your computers. Update CortexKit here first. |
| `sync_conflict_unresolved` | Resolve the different synced values before making this change. |
| `statement_outdated` | This change predates reviewed sync sets and cannot change a synced name. Nothing changed; update the app and review the name again. |
| `fenced` | Another process took over the vault. |
| `corrupt` | The vault could not read the credential. |
| `needs_reauth` | Sign in again to use this credential. |
| `store_error` | The vault could not complete the operation. |
| `invalid_plan_tier` | The plan tier is invalid. |
| `charge_basis_override_not_allowed` | Only saved API keys and gateways can have a charge basis override. |
| `approval_declined` (charge basis) | The operator declined this charge basis change. |
| `approval_unavailable` (charge basis) | The vault could not confirm this charge basis change. |
| `approval_declined` (this-computer-only setters) | The operator declined this change. |
| `approval_unavailable` (this-computer-only setters) | The vault could not confirm this change. |
| `invalid_provider_id` | A provider ID is invalid. |
| `declared_grant` | This grant is managed by its module. |
| `member_grant_sharing_switch` | This grant is managed by the sharing switch. |
| `policy_root_protected` | The policy root cannot be changed by this operation. |
| `github_app_companion_protected` | The GitHub App companion cannot be changed by this operation. |
| `gateway_fixed` | This gateway setting cannot be changed after creation. |
| `invalid_category_name` | The category name is invalid. |
| `invalid_principal` | The grant principal is invalid. |
| `transfer_key_reserved`, `transfer_key_protected` | This operation is not permitted on the transfer key. |
| `condition_home_owned`, `remote_record_home_watch` | This item is managed by its home vault. |
| `credential_id_is_remote` | For a save under the id of a login on another computer, the text and the `detail` of [`login.start`](#loginstart); `apikey.create` and `gateway.create` answer the same. If the vault can't read the copy: This credential belongs to another vault. |
| All other mapped codes | The vault refused the operation. |

## 20a. Desktop access approvals (`operator.request`, `operator.request_status`, `access.approve`)

The Alfonso desktop can approve a plugin's enrollment, or give a module or an
enrolled plugin `read` or `list` access to more credentials, without the master
key. The desktop asks the vault with `operator.request`; the vault checks
everything the change would check, stores a pending access request, files one
approval card in Cingulate and answers `approval_required`. The person approves
the card in an Alfonso app, which signs an envelope over the vault's statement and
calls `access.approve`. The vault verifies the envelope and applies the stored
change in one transaction. `operator.request_status` reads the outcome.

Every other grant operation (`sign`, `open`, `deposit`, `account_token`, `seal`,
`policy_token`, `installation_token`), and any selector other than `exact` or `category`, stays
terminal-only (`ck auth grant`). `ck auth enroll approve` and `admin.op` are
unchanged by this section.

### Admission and roles

`operator.request` and `operator.request_status` use the desktop admission gate
of § 20. `operator.op` still refuses `admin.enroll_approve` and
`admin.grant_create_v2` with `operator_op_not_allowed`: the desktop widens access
only through an approval that a paired device signed or the person confirmed.
`access.approve` is served on paired approver routes and on the confirmed desktop route
(below).

The management manifest declares `operator.request` and `access.approve` as
`Mutate`, and `operator.request_status`, `enrollment.list` (§ 16a) and
`login.providers` (§ 16a) as `Query`.

Before a vault's switch to fleet permissions, only the secrets home approves. A vault
**approves** when its secret-home role is `Single` or `Home`, or when it is in fleet mode,
whatever its role. Otherwise every check that names the role answers with the role refusal,
unchanged, on every route:

| Role | Reply under `result` |
|---|---|
| `Remote` | `{"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":"fed-computer:<32 hex>"}}` |
| `RemoteSetupIncomplete` | `{"error":{"code":"remote_setup_incomplete","class":"permanent","remedy_member":"fed-computer:<32 hex>"}}`, `remedy_member` only when known |
| role unreadable | `{"error":{"code":"store_error","class":"transient"}}` |

A role refusal on `access.approve` is never reported as `approval_invalid`. A
plugin enrolling on another computer is approved there with
`ck auth enroll approve`.

### `operator.request`

Params are exactly `{request_key, op}`. `request_key` is 16 to 64 ASCII
characters of `[A-Za-z0-9_-]`, chosen by the desktop and saved before it sends:
the same key and the same op always refer to one request. `op` is one
`AdminOpBody`, as `ck auth` sends it to `admin.op`:

- `admin.enroll_approve` (`v` 2): `request_id`, `final_name`, optional
  `display_name`, optional `grant_requested`. `keep_grants` must be absent or
  `false`.
- `admin.grant_create_v2` (`v` 2): `principal_kind` (`reserved` or `enrolled`),
  `principal_id`, `selector_kind` (`exact` or `category`), `selector`, and
  `operation` (`read` or `list`).

The vault re-serializes `op` from its typed value: object keys in RFC 8785 order,
no whitespace, defaulted fields omitted, so `keep_grants:false` and an omitted
`keep_grants` are the same op. Those bytes are stored, compared on key reuse, and
hashed (lowercase hex SHA-256) as the statement's `op_sha256`.

One write transaction runs these checks, in this order, and stores the request.
No Cingulate call is made while it is open.

1. **Key.** A known key with different op bytes is `request_key_reused`. A known
   key with the same op bytes replays: an ended request, or one whose card was
   filed, returns its `approval_required` payload again (also after a
   `card_unavailable` reply) or its stored no-card result, and files nothing. A
   live request whose card was never filed files again (see the reply below); on a
   vault that does not approve it gets the role refusal instead.
2. **Role.** A vault that does not approve answers the role refusal and stores
   nothing.
3. **Shape.** Any other op, `keep_grants:true`, an operation other than `read` or
   `list`, or a selector kind other than `exact` or `category` is
   `op_not_requestable`. A `v` the vault does not serve is
   `op_version_unsupported`. `admin.op` keeps creating every grant it creates
   today; this filter is the desktop's only.
4. **Preflight.** Every check the change's apply runs, in the apply's order,
   writing nothing:
   - enrollment: an invalid `display_name` (the store's display-name refusal), an
     invalid `final_name` (`invalid_principal`), a missing, non-pending or
     expired pending enrollment (`not_found`), a `final_name` held by a live
     plugin (`enrollment_name_in_use`), a `final_name` that already has grants
     (`enrollment_name_has_grants`); with `grant_requested:true`, each stored
     requested grant is validated for `enrolled:<final_name>` and refused with the
     grant check's code;
   - grant: an invalid category (`invalid_category_name`), a reserved key (its
     `*_reserved` code, for example `bus_key_reserved` or `transfer_key_reserved`),
     the store's grant validation (its code), and for `enrolled:<name>` no live
     enrolled plugin of that name (`principal_not_enrolled`). The desktop grants
     access only to a plugin name that has enrolled; a plugin still asking to
     enroll gets its access with its enrollment card (`grant_requested`).
     `admin.op` does not run this last check.
5. **Hold window.** A card about a pending enrollment is accepted until 12 hours after the
   plugin asked, also after an earlier card that nobody answered. A plugin that earlier
   cards kept pending longer than that is `enrollment_hold_exhausted`; nothing is stored,
   and the plugin has to ask again.
6. **Already live.** A grant whose row already exists answers at once with the
   op's result and no card: `{"grant_created":false,"already_granted":true}`,
   plus `"declared_covers":true` when a module's declared grants cover it. The
   request is stored as `approved` and its key replays that result.
7. **Approver.** With no registered paired-device approval key and both local desktop approval
   switches off: `no_approver`, nothing stored.
8. **One per target.** A live request for the same pending enrollment, or with the
   same op bytes for a grant: `access_request_pending`.
9. **Cap.** At most 16 live requests; a 17th is `too_many_pending`.

The transaction stores the request (card unfiled), its statement and an
`access_request` audit row with the actor `operator_app:alfonso-desktop`. For an
enrollment it moves the pending enrollment's expiry to one hour after the request's
expiry if that is later; it never shortens it. After a card that ran out, the desktop can
therefore ask again with a new key while the plugin waits. The plugin keeps polling `auth.enroll_poll`
unchanged.

After the commit the vault files the card. When the filing call succeeds the
reply is:

```json
{"approval_required":{"request_id":"<64 lowercase hex>","statement_b64url":"<unpadded base64url>","expires_at_ms":1}}
```

When it fails, the request stays stored and the reply is the transient
`card_unavailable`; send the same key again to retry. The app reads the outcome
with `operator.request_status`.

All replies, including refusals, are `Response` frames carrying the reply under
`result`. Refusals are `{"error":{"code","class"}}` with no message (the role
refusals add `remedy_member`). Params that are not exactly the two keys, a key that
breaks its grammar, or an `op` that does not decode get
`{"error":{"code":"invalid_params","class":"permanent"}}` in the same shape (§ 1a).

| Code | Class | When |
|---|---|---|
| `request_key_reused` | `permanent` | The key is bound to different op bytes. |
| `secret_home_elsewhere`, `remote_setup_incomplete` | `permanent` | Role refusal (table above). |
| `op_not_requestable` | `permanent` | Step 3. |
| `op_version_unsupported` | `permanent` | Step 3. |
| `not_found` | `permanent` | The pending enrollment is missing, no longer pending, or expired. |
| `enrollment_name_in_use` | `permanent` | A live plugin already has `final_name`. |
| `enrollment_name_has_grants` | `permanent` | `final_name` already has grants. |
| `principal_not_enrolled` | `permanent` | A grant to `enrolled:<name>` with no live plugin of that name. |
| the apply's grant and name codes | as the store maps them | For example `invalid_principal`, `invalid_category_name`, `bus_key_reserved`, `transfer_key_reserved`. |
| `enrollment_hold_exhausted` | `permanent` | Step 5. |
| `no_approver` | `transient` | Step 7. |
| `access_request_pending` | `permanent` | Step 8. |
| `too_many_pending` | `transient` | Step 9. |
| `card_unavailable` | `transient` | The request is stored but the card could not be filed. |
| `store_error` | `transient` | The store failed. |

### The statement: `ck-vault-access-statement/v1`

The statement is canonical JSON with the tag in `v`, object
keys in RFC 8785 order, no whitespace, absent optional keys omitted (never
`null`), digests in lowercase hex. The app shows it and signs over its SHA-256.

| Field | Value |
|---|---|
| `v` | `ck-vault-access-statement/v1` |
| `request_id` | The vault-minted request id: 32 random bytes as 64 lowercase hex. It is not the request key and not the pending enrollment's id. |
| `computer` | This vault's `fed-computer:<32 hex>`. Omitted when the vault has no recorded member id; the app then shows no computer. |
| `op_sha256` | SHA-256 of the canonical op bytes. |
| `kind` | `enroll` or `grant`. |
| `principal` | `enrolled:<name>` or `reserved:<module>`. |
| `proposed_name`, `final_name` | Enrollment only. |
| `display_name` | Enrollment only: the label the apply will store, the trimmed `op.display_name`, else the proposed label. Omitted when neither exists. |
| `grants` | The grants the apply will write, each `{selector_kind, selector, operation}`. An enrollment lists 0 to 4 entries from the pending request when `grant_requested` is true, otherwise none; a zero-grant card is valid. A grant lists exactly one. |
| `issued_at_ms`, `expires_at_ms` | The request's creation and expiry (creation plus 1 hour). |

**Grammar.** The desktop adds no bound beyond what the vault already enforces, and
a valid card must be drawable:

- an enrolled name (`final_name`, `proposed_name`, the name in `enrolled:<name>`)
  uses the enrollment-name grammar, which is the category-name grammar
  `^[a-z][a-z0-9-]{1,31}$`;
- a `reserved` principal id is any non-empty string without `|`, with no length or
  character-set cap;
- a `category` selector matches `^[a-z][a-z0-9-]{1,31}$`;
- an `exact` selector is any non-empty string the reserved-key rules admit, with no
  length or character-set cap;
- `display_name` is 1 to 40 Unicode scalar values with no control, line or
  paragraph separator, bidirectional or zero-width characters;
- `grants` has 0 to 4 entries; `selector_kind` is `exact` or `category` and
  `operation` is `read` or `list`. An app refuses to draw a card with any other
  value (the decoder-only sample below carries one).

### The envelope: `ck-vault-access-envelope/v1`

A paired app signs these canonical bytes; the confirmed desktop sends them unsigned:

| Field | Value |
|---|---|
| `v` | `ck-vault-access-envelope/v1` |
| `request_id` | The statement's `request_id`. |
| `statement_sha256` | Lowercase hex SHA-256 of the statement bytes. |
| `decision` | `allow`. |
| `device_fingerprint` | The 32-hex fingerprint of the approving device, or of the vault's own computer on the confirmed desktop route. |
| `issued_at_ms` | The app's time of approval, at most `9007199254740991`. |

The vault refuses with `approval_invalid` a non-canonical or malformed envelope,
another tag, a `request_id` that is not
64 lowercase hex (a ULID or uppercase hex is refused), a `decision` other than
`allow`, a fingerprint that is not the caller's, or (on a paired route) an invalid
[paired approval signature](#secretphone_keys_register) over the envelope bytes
for the registered key. The 120 000 ms issue-time window applies as described below.

### `access.approve`

**Paired approver route.** Params are exactly `{envelope_b64url, signature_b64url}` (unpadded
base64url). The bind is the paired phone's, as for the other phone operations, in
this order: a paired build whose `peer_build` is not `production` gets
`phone_not_attested`; params that are not exactly those keys (`card_ref`
included) get the transport `Error` frame
`{"code":"invalid_params","message":"params not decodable: invalid secret params"}`;
an unavailable pairing lookup gets `pairing_unavailable`; an unpaired or
unregistered phone gets `phone_not_registered`; then the role refusal; then the
approval-key lookup and the envelope checks. `access.approve` never writes the phone
observation row, whether it succeeds, is refused or replays.
An app does not need the phone's build mark; after pairing and role checks its
registered key must match the current Callosum proof or it gets `approval_key_unproven`.
The same proof check applies to a phone whose row says `attested_by: "android_key"`.

**Daemon-confirmed desktop route.** With `secret.desktop_confirm` on, the stamped
`alfonso-desktop` route serves `access.approve` with exactly `{envelope_b64url}`
and the local computer fingerprint, without a phone key. See "Desktop-confirmed
answers" below for the read, prompt and commit sequence. With the switch off the route
gets the uniform `not_found` on every role, also for an approval already queued when the
switch turns off.

The paired approver route runs the following in one transaction.
The confirmed route checks in a read first, then repeats the checks in the write:

1. The envelope checks above, including the phone signature, run before the
   vault looks up the request by `request_id`.
2. The vault checks the issue-time window before processing the lookup result:
   `|now − issued_at_ms|` over 120 000 ms is `approval_invalid` for every envelope
   except an identical resend from a paired device of the deciding envelope on an
   `approved` or `failed` request. The confirmed route also bounds replay by 120 s.
3. An unknown or pruned request, a `statement_sha256` that is not
   the stored statement's, or an `issued_at_ms` more than 120 000 ms before the
   request's creation is `approval_invalid`.
4. An identical resend (the same envelope bytes and approver fingerprint) returns
   the stored reply at any time while the request is still stored. The phone
   signature is verified, not compared. Any other envelope that reaches an
   `approved`, `failed`, or declined request is `already_decided`; an expired one
   is `expired`.
5. A pending request past its expiry is marked `expired` and refused `expired`. A
   live request with an envelope issued at or after its expiry is
   `approval_invalid` and stays pending.
6. The preflight of `operator.request` runs again, including
   `principal_not_enrolled`. For a grant to `enrolled:<name>`, a live plugin of
   that name that is not the one reviewed (revoked and enrolled again) is
   `statement_changed`. The vault then rebuilds the statement from current rows;
   different bytes are `statement_changed`. Each of these ends the request
   `failed` with that code and applies nothing.
7. The request is marked `approved` and the stored op is applied. If the apply
   refuses, the request ends `failed` with the apply's code and nothing is applied.
8. After an approved enrollment, the pending enrollment's expiry becomes at least
   now plus 15 minutes, so the plugin has time to collect its token with
   `auth.enroll_poll`.

Approved:

```json
{"state":"approved","request_id":"<64 lowercase hex>","result":{"grant_created":true}}
```

`result` is exactly the reply `admin.op` gives for the op: for an enrollment
`{"enrollment_id","name","display_name"?}`; for a grant, `{"grant_created":true}`
when the approval wrote the grant, or `{"grant_created":false,"already_granted":true}`
when the exact grant already existed at apply time. A grant result also includes
`"declared_covers":true` when declared grants cover it (omitted when the declared
sets cannot be read). A failed decision answers its refusal
`{"error":{"code","class"}}`; an identical resend gets the same reply and writes no
second audit row. Every decision stores the envelope's SHA-256, the fingerprint,
the decision time and the reply.

On a paired approver route the reply travels as the paired operations' `Response` under
`result`; on the confirmed desktop route it is wrapped the same way. Refusals are
`Response` frames except the transport `invalid_params` `Error`:

| Code | Class | When |
|---|---|---|
| `invalid_params` | (transport Error frame, no class) | Params are not exactly the route's keys. |
| `phone_not_attested` | `permanent` | Phone route, the paired build is not `production` (simulator, development). |
| `pairing_unavailable` | `transient` | Paired approver route, the pairing lookup failed. |
| `phone_not_registered` | `permanent` | Paired approver route, the device is not paired or has no approval key. |
| `approval_key_unproven` | `permanent` | App route, or a phone whose row says `attested_by: "android_key"`: Callosum proof is missing or does not match the stored key. |
| `secret_home_elsewhere`, `remote_setup_incomplete` | `permanent` | Role refusal, with `remedy_member`. Never in fleet mode, where every vault approves. |
| `approval_invalid` | `permanent` | Steps 1, 2 and 4 (wrong signature, wrong tag, `decision` not `allow`, digest mismatch, issue time outside 120 s or more than 120 s before the request, `request_id` grammar, unknown request, issued at or after expiry). |
| `expired` | `permanent` | The request is past its hour. |
| `already_decided` | `permanent` | Another envelope for a decided request, or any envelope for a declined one. |
| `not_found` | `permanent` | Trusted desktop with `secret.desktop_confirm` off; or the apply's own refusal when the pending enrollment is gone (a failed decision). |
| `enrollment_name_in_use`, `enrollment_name_has_grants`, `principal_not_enrolled`, `statement_changed` | `permanent` | Failed decision (step 5). |
| the apply's grant codes | as the store maps them | Failed decision. |
| `store_error` | `transient` | The store failed; the request stays pending. |

**Actors and audit.** The requester is `operator_app:alfonso-desktop`. The approver
is `fed-phone:<fingerprint>` or `fed-app:<fingerprint>` on paired-device routes,
and `desktop_confirmed:fed-computer:<32 hex>` on the confirmed desktop route. An approval writes an `access_approval` audit row (credential id
= the request id) with the approver as actor; the op's own audit rows and the
`approved_by` value of the new enrollment carry the same approver. A failed
decision writes no `access_approval` row.

### `operator.request_status`

Params are exactly `{request_id}`; others are `invalid_params`. The reply is
`{state, expires_at_ms, result?, refusal?}`: `state` is `pending`, `approved`,
`refused` (declined in Cingulate), `expired` or `failed`; `result` is the op's
result when approved, and `refusal` the code when failed. Unknown or pruned ids
get `not_found`.

### Lifetime

A request is **live** while it is `pending` and the vault's time is before
`expires_at_ms` (creation plus 1 hour). Every path uses this: a pending request past
its expiry reads `expired` before the sweep writes it, and nothing moves it to
`approved`, `failed` or `refused`. A refusal or expiry never shortens the pending
enrollment's expiry. Ended requests are pruned 24 hours after they end, with their
key; a pruned request is `not_found` and its key is free again.

### Approval cards in Cingulate

The vault files and settles cards itself through the daemon's outbound client
(requester `reserved:claustrum`), on the `cingulate` module's management route,
with a 20-second deadline per call and never while a store write is open:

| Call | Params the vault sends | Success it reads |
|---|---|---|
| `consent.request` | `{"kind":"vault_access","vault_access":{"statement_b64url":"<statement>"}}` | `{"elicitation_id":"<id>"}` |
| `consent.withdraw` | `{"elicitation_id":"<id>"}` | the card's record, `withdrawn` for a pending card |
| `consent.detach` | `{"elicitation_id":"<id>"}`, only for a card about a [saved secret](#secretuse-the-sender-contract) | the card's record, with `detached: true` for a pending card |
| `consent.answers` | `{"since":<cursor>}`, `0` on first use | `{records, cursor, continuation?}` |
| `consent.ack` | `{"cursor":<cursor>}` | `{"ok":true}` |

Cingulate returns one `elicitation_id` for byte-identical statement bytes while
that card is pending, so a same-key retry or a concurrent filing converges on one
card. A record carries `elicitation_id`, `state` (`answered` or `expired`),
`answered_choice_id` (`allow` or `decline`, answered only) and the filed body under
`vault_access.statement_b64url`. Records match requests by the SHA-256 of that
statement, so a decline counts even when the vault never learned the card's id.
A bodiless tombstone (`{elicitation_id, state:"expired", settled_at}`) matches only
by a recorded id; other unmatched records are skipped. A decline marks a live
request `refused` and applies nothing; an allow record changes nothing (only
`access.approve` approves).

One daemon task reads the feed at startup and every 10 seconds while any access
request needs it. Each page's outcomes and its cursor commit together; a page with
`continuation` is followed at once by `since = continuation`, and the vault then
acknowledges the committed page's cursor. When a request ends with its card open,
the vault withdraws the card; a failed withdraw is retried on the next pass.
Until Cingulate serves the `vault_access` kind, filing fails and `operator.request`
answers `card_unavailable` with the request stored.

#### Grant cards and the shared answer feed

For a migration or a grants-mode proposal the vault uses the same route, only
when Cingulate advertises `grant-payload-v2/v1`. It commits a filing claim with
`last_attempt_ms` before any call, and only records the reply while the batch or
proposal still matches. It sends `consent.request` with exactly
`{kind:"grant", dedup_key, grant:{record_b64url, payload_b64url}}`, and
[`grant.subject_names`](#display-names-on-grant-cards) when Approvals accepts it; `dedup_key`
is the grant id and the two unpadded base64url strings are the stored unsigned
record and payload bytes. Neither initial filing nor refresh sends
`expires_in_ms`. Omitting it expires the card at `deliver_until_ms` and keeps
that deadline on refresh; Cingulate rejects an explicit TTL that would exceed
the delivery deadline. A lost reply can be recovered by reusing the pending
card's deduplication key after checking the feed for a settled card.

The same answer reader also runs while migration is frozen, a withdrawal is
outstanding, or a grants-mode proposal is `pending` or `filed`. A grant feed
record matches the known card id or the grant id in the filed `grant` body.
An `answered` record with `answered_choice_id:"allow"` marks the card answered;
`"decline"` marks it declined. Expiry or withdrawal can also end a card, and
ended cards do not reopen on a late filing reply. A bodiless expiry tombstone
that cannot yet be matched by card id is retained for 25 hours. Storing a
later filing reply for that id applies the tombstone in the same transaction.
Outcomes for all card kinds and the page cursor commit together before the
vault acknowledges it. The feed carries no signature and never applies a
grant: only the signed `fleet.record_deliver` container can do that.

##### Display names on grant cards

`grant.subject_names` is an optional member of a grant card's `consent.request`.
It is a JSON object. Each key is the exact `subject.id` of a row. Each value is
the name that Approvals shows for that subject:

```json
{"github_app:20418":"example-one-alfonso"}
```

**The member is not signed.** Use it only to show the card. Do not use it to
make a decision. The record bytes, the payload bytes and `dedup_key` are the same
with the member and without it.

| Subject kind | Name |
|---|---|
| `bot` | The slug of the one active GitHub App with that app id |
| `credential` | The text of the saved key's `connectors.list` row: `name (label)`, or `name` if the row has no `label` |
| Other kinds | No entry. A secret's `subject.id` already contains its name |

These rules apply:

- The vault sends the member only when module `cingulate` provides the capability
  `grant-subject-names/v1` in the daemon's `catalog.list`. An older Approvals
  refuses unknown members. If the vault cannot read the capability, it does not
  send the member.
- Each name has 1 to 64 Unicode scalars. Each scalar passes
  `subc_protocol::manifest::is_display_safe_char`, so control characters are not
  permitted.
- All or none: the member has one entry for each different `bot` and `credential`
  id in the card's rows. If one of these ids has no valid name, the vault does
  not send the member. The vault does not send an empty object.
- Each key is the id of a row on the same card. Approvals refuses other keys.
- On a batch card, the member is beside `grant.records` and applies to all records.
- A card with `grant.alternatives` does not have the member.
- A missing name does not prevent the filing. The vault files the card without
  the member.
- The vault reads the names again each time it files the card. The same stored
  state gives the same names. If an App has a new slug, Approvals sees changed
  content for the same `dedup_key`, withdraws the open card and files a new card.

The member applies to a bot’s card for new repositories (`manifest.propose_bindings`),
the card of the Secrets switch and the card after a join.
See the [recorded requests](../crates/credentials-module/tests/fixtures/grant-subject-names-v1/).

| Source | Pinned revision | Vendored sample set | SHA-256 of `SHA256SUMS` |
|---|---|---|---|
| Cingulate `test-vectors/grant-card-v2.3` | `grant-card-v2.3` (tag object `a82f52c7`, commit `56950bb650e66ddcd9b3634cfecd77850804aa6f`) | [Verbatim served samples](../crates/credentials-module/tests/fixtures/cingulate/grant-card-v2.3/) | `7b29b86b68c436e4c6a830be305535f336c64e710249752406c6ca571b8fcf39` |
| Cingulate `test-vectors/grant-card-batch-v2` | tag `grant-card-batch-v2` | [Verbatim recorded samples](../crates/credentials-module/tests/fixtures/cingulate/grant-card-batch-v2/) | `3accae6b2dc099a356a1849cac961c966ad13c1770d12db1107a66fc849a1bca` |
| Cingulate `test-vectors/flow-install-grants-v2` | tag `flow-install-grants-v2` | [Verbatim recorded samples](../crates/credentials-module/tests/fixtures/cingulate/flow-install-grants-v2/) | `00e8985baacc6228eeef1ecdf1151d8c3fba11374117771186aaa523f4700030` |
| Cingulate `test-vectors/vault-late-answers-v1` | tag `vault-late-answers-v1` | [Verbatim recorded samples](../crates/credentials-module/tests/fixtures/cingulate/vault-late-answers-v1/) | `fdb65375895d945412c3a3a711ab3624bc5d0c9831aeca17e33d18addf004ead` |
| Cingulate `test-vectors/secret-rule-port-v1` | tag `secret-rule-port-v1` | [Verbatim recorded samples](../crates/credentials-module/tests/fixtures/cingulate/secret-rule-port-v1/) | `4fd447fcbff75e9ac42d8dbf44315298dab7101432f5f159d00a81e028b58d8e` |
| Cingulate `test-vectors/secret-sign-in-v1` | recorded for Approvals 0.87.0, not tagged yet; the checksum pins it | [Verbatim recorded samples](../crates/credentials-module/tests/fixtures/cingulate/secret-sign-in-v1/) | `fcb22081a009aaf963c64827fd0d39547a103b49dec90cbee9a6de5eb7e51eea` |
| Cingulate `test-vectors/consent-app-features-v1` | tag `consent-app-features-v1` | [Verbatim recorded samples](../crates/credentials-module/tests/fixtures/cingulate/consent-app-features-v1/) | `c2a5eb64218b98ed156c8f3ebed98a8ea418f748619e44046a3a2664a1d1833b` |

### Recorded samples

`crates/credentials-module/tests/vectors/vault-access-approval-vectors-v1/` holds
`cases.json`, `contract-fixtures.json`, `decoder-only.json` and their `SHA256SUMS`;
its `README.md` explains the layout and groups the cases. `cases.json` is recorded from the vault's real
handlers through the desktop and phone routes, plus the retired
[unsigned desktop approvals](#unsigned-desktop-samples):

- the statement and envelope as literal bytes with their SHA-256, with and without
  `computer`, plus the phone's DER signature and public key;
- every `operator.request` reply listed above, each `access.approve` refusal in the
  frame its route sends, approvals of a zero-grant and a 4-grant enrollment card
  and of a card with non-ASCII and punctuation strings, the no-card already-live
  results with and without `declared_covers`, a decline, expiry, failed decisions
  and identical resends, and `operator.request_status` in each state;
- the vault's outgoing `consent.request`, `consent.answers`, `consent.ack` and
  `consent.withdraw` params;
- `enrollment.list`, `login.providers`, `login.start` by id and
  `provider_required` (§ 16a, § 21).

The vault's clock is fixed for the recording. Only two values are replaced after
recording, both random and in no signed byte: the `enrollment_id` in an enrollment
approval's result (64 zeros) and the `login.start` session id (32 zeros).

`contract-fixtures.json` holds labelled fixtures, not recordings: the Cingulate
replies the vault's stand-in serves, written from Cingulate's requester contract
(a filing reply, allow and decline records, a tombstone, a withdraw result, a
two-page `consent.answers` feed and a `consent.ack` result). The decline record's
`answered_choice_id` is the value the vault reads (`decline`). They are checked
against Cingulate's implemented `vault_access` kind before desktop approval is
used. `decoder-only.json` is a synthetic statement no vault mints, with an unknown
grant `selector_kind`; apps must refuse to draw it.

Regenerate all four files from the handlers; do not edit them by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib access_approval_samples_tests::vault_access_approval_samples_regenerate_byte_for_byte -- --exact
```

Apply the tag `vault-access-approval-vectors-v1` only after the handlers and
samples are on master and CI is green. The tag is immutable once created.

## 21. `login.start`, `login.complete`, `login.cancel`, `login.watch`

These methods use the desktop admission gate in § 20. The vault performs the
provider exchange and deposit. The app opens the public login URL or supplies
the required user input; it does not receive tokens, private device codes or
the OAuth code verifier (PKCE). The store and audit operations are those of
`ck auth login --provider <name>`, with the actor `operator_app:alfonso-desktop`.

### `login.start`

Params: `{provider?, id?, replace, items?, device?, account_id?, connect_ref?, media?, resource?, client_id?, client_secret?, scopes?, replace_account?}`. `provider` and `id`
are strings; `replace` is a required boolean and `device` an optional boolean.
The provider names are those accepted by `ck auth login --provider <name>` and the `provider`
values of `login.providers` (§ 16a). With no `id`, the
vault resolves the provider's default, preferring OAuth, then Google OAuth,
then an API-key row. A mismatched or invalid id is refused before provider I/O.
`replace: false` refuses an existing resolved id at start; the check at commit
is authoritative. `replace: true` may replace only a credential of the same kind.
In key mode with `replace: true`, send `items` for a synced name. The vault checks
the set at start and again in the replacement transaction (which also writes any
default provider IDs). `items` is invalid in other modes. A key-mode replacement
without `items` for a name that exists and is synced is refused with the
permanent result error `statement_outdated` at start, or the terminal event
`{event:"failed",reason:"statement_outdated"}` if the name became synced before
commit. A late refusal uses the terminal event `{event:"failed",reason:"not_found"}`
for a set that is no longer current (and for a browser-mode replacement of a
synced name, which has no reviewed form),
`{event:"failed",reason:"sync_update_needed"}` for a name that a newer vault changed,
or `{event:"failed",reason:"sync_conflict_unresolved"}` for different live values.
The provider `appstoreconnect` or any `tokenkey:` id instead gives the permanent
result refusal `use_key_create`, whether `replace` is true, false or absent.
This refusal does not look up the record.

**Another account.** A browser or device sign-in with `replace: true` can end with
another account than the saved one. The session then ends with
`{event:"failed",reason:"account_changed",message,detail}` and nothing is saved. `message` is a
text for the person that says what differs. `detail` has `difference`, and `saved_name` and
`new_name` as far as the logins have a name that a person knows; an id is never given as one:

| `difference` | The new sign-in is |
|---|---|
| `account` | another account |
| `organization` | the same Claude person in another organization |
| `workspace` | another ChatGPT workspace |
| `person` | another person in the same ChatGPT workspace |
| `saved_unknown` | a known account, but the saved login doesn't say which account it belongs to |

Treat an unknown value like `account`. If the new sign-in doesn't say whose it is, or only one of
the two names the organization or the ChatGPT person, there is nothing to compare and the sign-in
is saved. Ask the person, and start the sign-in again
with `replace_account: true` to let the new account take the place of the saved one. It
counts for that session only. Handles and permissions stay; the plan, the organization and
the person of the old account go. `false` is the same as leaving it out. `true` without
`replace: true`, `true` in `key` mode, and `null` are `invalid_params`. The rule also holds
for Google Workspace and Slack. `ck auth login --replace-account` does the same: its
`admin.store_with_identity_policy` carries the optional `replace_account: true`, and without
it the vault refuses a sign-in to another account with `account_changed` (`permanent`). It
refuses an import (`audit_op: "import"`) of another account in the same way. The
[samples](../crates/credentials-module/tests/fixtures/login-account-change-v1/README.md)
show every case.

**Labelled ids.** In every mode, `id` is the row's default id or that id with
one `:label`, which adds another account for the same provider: `apikey:openai:work`
beside `apikey:openai` in `key` mode, or `antigravity:google:work` beside
`antigravity:google` in browser mode. The label follows the
[`apikey.create`](#apikeycreate) naming rule: it is nonempty and contains no `:`,
whitespace, control characters or `|`. Any other id is refused with the permanent
`invalid_params` result error before provider I/O, a session or an audit row,
whatever `replace` and `device` say. This applies when signing in again by id
too. The [labelled key samples](../crates/credentials-module/tests/fixtures/login-labelled-key-v1/README.md)
show a second OpenAI key started, completed and listed beside the first, the
`exists` refusal for the same id with `replace: false`, and `invalid_params` for
a label with a space; the [Google sign-in samples](../crates/credentials-module/tests/fixtures/login-google-v1/README.md)
show the same for a second Antigravity account.

**Signing in again by id.** `provider` may be omitted to sign in again to a
stored login. Then `id` and `replace: true` are both required (otherwise
`invalid_params`), and the record must exist in this vault. An id that exists nowhere here
gets the uniform `not_found` `Response`; the id of a shared copy gets
`credential_id_is_remote`, as below. The vault derives the provider from the one catalog entry,
in either the login or the API-key table, whose default id the stored id matches,
then starts exactly as if that `provider` had been sent with the same `id`,
`device`, `account_id` and `resource`: `device: true` on an API-key row is still
`invalid_params`, and a row that prompts for an account id still needs
`account_id`. `copilot:github` starts its device login, `apikey:google` a key
session, and an OAuth row (including `oauth:google` and `antigravity:google`) its
browser login. An id that matches no entry or more
than one, or whose entry the desktop cannot sign in to (Snowflake and
the other proprietary drivers), is `provider_required` (`permanent`): ask the
person to choose the provider. With `provider` given, behavior is unchanged.

**A login that lives on another computer.** A shared copy can't be signed in to on the
computer that borrows it. For such an id, in every mode, with and without `provider` and
whatever `replace` says, `login.start` refuses with `credential_id_is_remote` (`permanent`)
before a session, a listener or provider I/O:

```json
{"error":{"code":"credential_id_is_remote","class":"permanent",
 "message":"The login oauth:anthropic lives on Mac Studio. …",
 "detail":{"home_computer":"fed-computer:<32 hex>","home_computer_name":"Mac Studio"}}}
```

`message` is a text for the person. It says on which computer the login lives, the `ck auth
login` command that signs in to it again there, and an id under which another account can be
saved here. `home_computer_name` is absent when the vault doesn't know the name; the message
then says "another of your computers". Older vaults opened the browser and ended the session
with `store_error`, or answered `not_found` when signing in again by id. If the copy arrives
while a session is running, the session still ends with
`{event:"failed",reason:"store_error"}`, which then also carries that `message` and `detail`.

The success result is `{session, mode, url?, url_complete?, user_code?}`. `session`
is an opaque 32-character lowercase hex string bound to the starting channel
and epoch. The modes and their public fields are:

| Mode | Selection | Public fields besides `session` and `mode` |
|---|---|---|
| `key` | The provider has an API-key row and has no OAuth login, or the id selects that row with `apikey:`. | None. |
| `device` | The OAuth wire uses device login, either by default or on `device: true`. | `url` (the driver's verification URI), `user_code`, and `url_complete` only when supplied by the provider. |
| `loopback` | A browser OAuth wire with a bound loopback listener. | `url` (authorization URL). |
| `paste` | A browser OAuth wire with no available listener but a code-display redirect. | `url` (authorization URL). |

`account_id` is a string required only for a key row that prompts for one; it
is invalid elsewhere. `device: true` on a key session or on a wire that does
not serve device login is also invalid. Proprietary drivers
(Cursor, Devin, Snowflake, DigitalOcean) are not served. Bare `google` selects
Gemini CLI's Google sign-in, while `apikey:google` can start in `key` mode.
The CLI picker's company gateway and other-API-key flows are not wire inputs.

**Gemini CLI and Antigravity sign-in.** `provider: "google"` (default id
`oauth:google`) and `provider: "antigravity"` (default id `antigravity:google`)
run the same Google sign-in as `ck auth login --provider google|antigravity` and
store the same record. They start in `loopback` mode on the one redirect each
Google client is registered for: `http://127.0.0.1:8085/oauth2callback` for
Gemini CLI and `http://127.0.0.1:51121/callback` for Antigravity. Google shows no
code to paste, so if that port is taken the start is refused with
`login_port_busy`; there is no `paste` mode. The person can still paste the
browser's full callback URL into `login.complete` while the listener waits. The
authorization URL asks for offline access with `prompt=consent` and carries no
PKCE challenge: Google's installed-app clients authenticate the code exchange
with their public client secret. `device: true`, `connect_ref`, `media`,
`resource`, `client_id`, `client_secret` and `scopes` are `invalid_params`.

After the exchange, Antigravity looks up (or provisions on the free tier) the
Google Code Assist project and stores it with the refresh token; Gemini CLI does
not. Both read the account email from Google's userinfo when it is available and
store it as both `account_id` and `email`. A rejected or expired code (HTTP 400
from Google's token endpoint) ends with the terminal event
`{event:"failed",reason:"callback_invalid"}`. Any other token endpoint failure,
or an Antigravity project that cannot be found or provisioned, ends with
`reason:"provider_error"`. Neither stores a credential or changes the prior one.
The [Google sign-in samples](../crates/credentials-module/tests/fixtures/login-google-v1/README.md)
record start, watch and complete for both providers, signing in again by id, a
second Antigravity account under a labelled id, and the refusals.

**Google Workspace sign-in.** For `provider: "google-workspace"`, provide
`client_id` and `client_secret` as nonempty strings for your own Google Desktop
OAuth client. On replacement (`replace: true`), omit both to reuse the sealed
client. `scopes` is an optional array of additional scope strings. The client
fields are valid only for Google Workspace and Slack, and `scopes` also for
[generic MCP](#asking-an-mcp-server-for-more-access), on the trusted desktop route described
above. A different caller receives the existing `operator_carrier_required`
route error. A partial client pair, wrong types, or these fields on another
provider are `invalid_params` (permanent). A replacement without client fields
on an id with no record (the account was removed) is the uniform `not_found`
`Response` at start, as when signing in again by id; without `replace`, a new
id with no client fields stays `invalid_params`. Workspace refuses `connect_ref`,
`resource` and `device: true`.

Google's fixed authorization and token endpoints use PKCE S256, a loopback
redirect, offline access, `prompt=consent` (including on replacement) and
`include_granted_scopes=true`. The vault requests the union of `openid`, `email`,
the caller's requested scopes and any previously granted scopes. The union is
at most 64 distinct scopes, where `email` and `profile` are the same scope as Google's
`userinfo.email` and `userinfo.profile`. Each is `openid`, `email`, `profile`, or
`https://www.googleapis.com/auth/<name>` with `name` matching `[a-z0-9._-]{1,128}`.
A bad scope or too many scopes gives `scope_not_allowed` (permanent) before
browser authorization. Workspace starts in the usual `loopback` mode.

Because of `include_granted_scopes`, Google's reply also names every scope that the
person's OAuth client was granted earlier. The vault only checks that the requested
scopes are there. It keeps the additional ones that a sign-in may request and leaves out
the others, such as `https://mail.google.com/`: listings don't show them, and the next
sign-in doesn't request them.

These completion refusals use the usual `login.watch` terminal `failed` event;
they do not store a credential or change the prior one on replacement:

| Reason | Class | Meaning |
|---|---|---|
| `refresh_token_missing` | permanent | The first sign-in did not return a refresh token. A re-consent without one keeps the existing refresh token. |
| `identity_missing` | permanent | Google's OIDC userinfo did not return a usable `sub`. |
| `scope_not_granted` | permanent | Google did not grant the full requested set. The event also includes the sorted `missing_scopes` array. For comparison, Google's `userinfo.email` and `userinfo.profile` scope URIs are equivalent to `email` and `profile`, respectively. Listings keep the granted spelling. |
| `client_mismatch` | permanent | The OAuth client differs from the one already bound to this id. |
| `account_changed` | permanent | The Google `sub` differs from the one already bound to this id, or none is bound to it. The event carries `message` and `detail` as for every provider. Use another id for the other account, or start again with `replace_account: true`. The refresh token of the old account is never kept for the new one. |

The [Google Workspace sign-in samples](../crates/credentials-module/tests/fixtures/google-workspace-signin-v1/README.md)
show start, progress, refusals, inventory and CLI output. The [own-client start
samples](../crates/credentials-module/tests/fixtures/own-client-start-v1/README.md)
pin the exact trusted-desktop request parameters beside the start replies and
terminal events. The [own-client rescope
samples](../crates/credentials-module/tests/fixtures/own-client-rescope-v1/README.md)
show signing in again with only the new scopes: the listing row before and
after, the requested union in the authorize URL, `scope_not_granted`,
`account_changed`, `scope_not_allowed`, `not_found` and `login_port_busy`.
The [Workspace scoped identity samples](../crates/credentials-module/tests/fixtures/google-workspace-identity-v1/README.md)
show verified and unverified identity in the connector reader's listing.

**Slack sign-in.** For `provider: "slack"`, use the `client_id` and `client_secret`
of your own internal Slack app configured for Slack MCP Server. On replacement
(`replace: true`), omit both to reuse the sealed app client. The same field and
trusted-route rules as Google Workspace apply, including the uniform
`not_found` for a replacement without client fields on an id with no record.
Slack uses `loopback` mode and refuses `connect_ref`, `resource` and
`device: true`.

The fixed Slack authorization endpoint uses PKCE S256 and requests the union of
the optional `scopes` array and any previously granted scopes as `user_scope`.
The union is at most 64 distinct strings matching `[a-z0-9.:_-]{1,128}`.
The fixed token endpoint uses HTTP Basic client authentication. The vault checks
Slack's `ok` flag even on HTTP 200 and refuses a grant that omits a requested
scope (`scope_not_granted`, with sorted `missing_scopes`). A failure does not
store a token or alter a previous credential.

The stored `account_id` is `<team.id>:<user_id>`, prefixed by `<enterprise.id>:`
when Slack supplies an enterprise. Missing usable identity yields
`identity_missing`; `org_name` is the Slack team name when supplied. A different
team, user, or enterprise for the same credential id yields `account_changed` unless
the start had `replace_account: true`;
a different app client yields `client_mismatch`. Without token rotation, the
access token has no expiry and the vault does not attempt to refresh it. With
rotation, revoked, expired, or invalid refresh tokens latch `needs_reauth`.

The [Slack sign-in samples](../crates/credentials-module/tests/fixtures/slack-signin-v1/README.md)
show start, progress, refusals, inventory and CLI output. The [own-client start
samples](../crates/credentials-module/tests/fixtures/own-client-start-v1/README.md)
pin the exact trusted-desktop request parameters beside the start replies and
terminal events. The [own-client rescope
samples](../crates/credentials-module/tests/fixtures/own-client-rescope-v1/README.md)
show signing in again with only the new scopes: the listing row before and
after, the requested union in the `user_scope` field, `scope_not_granted`,
`account_changed`, `scope_not_allowed`, `not_found` and `login_port_busy`.

`media` is an optional boolean for `key` mode with or without `connect_ref`.
It is `invalid_params` on a browser or device login, or if present as anything
other than a boolean (including `null`). For a new key at `"ask"`, only
`media: true` keeps a default `media-provider` group. At `"automatic"` the
defaults apply regardless of the choice; a replacement keeps the existing
groups. The `login.watch` outcome reports an actual drop.

`connect_ref` is a string of 1–128 bytes from `A-Za-z0-9._:-`. A malformed
reference (including `null`), a reference on a browser or device session, or a
reference with `replace: true` gives the permanent result refusal `invalid_params`.
A vault advertising `connect-ref-bound/v1` refuses to start a key session for a
flow-usable provider if the pair `(provider, connect_ref)` already has a live
binding. The refusal is `connect_ref_bound` (permanent), before `exists` and
without creating a session. A binding is live if it is not marked replaced
and its id, incarnation and fingerprint still match a local entry, even if
the key needs re-sign-in.

When a key session completes, the vault checks the reference again in the
credential's write transaction. If a live binding appeared in the meantime,
the session ends with `connect_ref_bound` instead of saving another key. If
the binding is dead or absent, the new flow-usable key pins the pair and binds
only approved grants that have no pin yet. Each newly bound grant adds one
`FlowGrantBind` audit row with the login actor. An older grant keeps its own
pin when the reference is reused. A key without a flow-usable catalog auth
descriptor can be created with a reference but writes no binding. Without a
reference there is no binding.

The [connect card media samples](../crates/credentials-module/tests/fixtures/connect-media-v1/README.md)
show `media` alongside `connect_ref` at `"ask"`: keeping and dropping the default
group in a key session, creating a token key, and refusing `media: null`.
The [labelled connection samples](../crates/credentials-module/tests/fixtures/login-connect-label-v1/README.md)
show how Desktop sign-in and phone deposit add a second key to an unbound connection
without replacing the provider's default key.
The [connection binding samples](../crates/credentials-module/tests/fixtures/connect-ref-bound-v1/README.md)
show refusal, deposit replay, and reuse after removal.

The hosted MCP providers in § 16a use OAuth with PKCE S256 (loopback only on
desktop). A start, including a replacement, discovers pinned authorization-server
metadata and registers a client for the exact loopback redirect. Registration and
discovery use the existing five-minute start limit and `login_start_failed`
refusal, except that a service which doesn't let the vault register refuses with
[`registration_refused`](#registration-refused). Notion, Linear, Atlassian, Canva, Stripe and Vercel register public clients
and do not use a client secret. Figma and Supabase require a client secret in
the registration reply. The vault keeps it private and uses HTTP Basic client
authentication for both the token exchange and refresh. The desktop receives
neither the client secret nor the tokens.

**Generic MCP sign-in.** For `provider: "mcp"`, supply an exact server URL as
`resource`. No other provider accepts `resource`. As for other browser logins,
`mcp` refuses `connect_ref`. Without an explicit `id`, the vault uses
`oauth:mcp:<host>`, replacing host characters outside `A-Za-z0-9._-` with `-`.
An explicit id must be `oauth:mcp` or `oauth:mcp:<label>`. Using an id held by a
different resource (or by a non-MCP credential) returns `id_in_use` (`permanent`):
choose another id. The same resource replaces only with `replace: true`. If a
different credential acquired the id during sign-in, `login.watch` ends with
`{"event":"failed","reason":"id_in_use"}` instead of replacing it.

<a id="asking-an-mcp-server-for-more-access"></a>
**Asking an MCP server for more access.** `login.start {provider:"mcp", id?,
resource, replace:true, scopes:[…]}` signs in again to add permissions, for example
the ones an MCP server names when it refuses a tool with `insufficient_scope`.
`scopes` holds 1 to 512 different names, at most 16 KiB together, each a valid
OAuth `scope-token` (RFC 6749: printable ASCII without space, `"` and `\`).
Anything else is `invalid_params`, as is `scopes` without `replace: true` or for a
hosted MCP provider. An id with no record is the uniform `not_found`, as when
signing in again by id. All of these are refused before any request to the server.

The vault requests the recorded grant together with `scopes`, in the authorization
URL and in a dynamic registration. If the grant isn't recorded, it requests the
scope of an ordinary sign-in together with `scopes`. When the sign-in is saved, the
vault compares the new grant with the stored one:

- If a stored scope is missing, `login.watch` ends with
  `{"event":"failed","reason":"scope_not_granted","missing_scopes":[…]}`, with the
  lost scopes sorted. The old sign-in stays as it was: tokens, version, grant and
  time. The vault revokes nothing. A new grant that is unknown counts as missing
  everything.
- Otherwise the sign-in is saved, also if a scope from `scopes` wasn't granted. The
  caller finds out by comparing the row's `scopes`.

A repeated sign-in without `scopes` requests the ordinary scope and may end with
fewer permissions than before. `ck auth login --provider mcp --resource <url>
--replace --scope <scope>` does the same as `scopes`. Its replacement
`admin.store_with_identity_policy` carries the optional `keep_granted_scopes: true`,
which makes the vault do this comparison and refuse with `scope_not_granted`
(permanent). The error text doesn't name scopes.

The [samples for more MCP access](../crates/credentials-module/tests/fixtures/mcp-more-access-v1/README.md)
show both listings before and after each outcome, a token refresh with and
without `scope`, a sign-in without a recorded grant, and the refusals.

The [desktop MCP sign-in samples](../crates/credentials-module/tests/vectors/desktop-mcp-signin-v1/README.md)
record the vault's browser-start replies with dynamic registration and with the
client document, along with refusals for missing, malformed, or inapplicable
`resource` values.
They also show the completion events and connector inventory after sign-in.

The server URL and every endpoint used in discovery or sign-in must be HTTPS,
including on private networks. HTTP is allowed only at `127.0.0.1`, `[::1]`, or
`localhost`, and only if the server URL itself is loopback. URLs cannot contain
userinfo or a fragment. Discovery refuses a redirect to a different host and
uses the vault HTTP client's response size and request time limits.

The vault probes the server with an unauthenticated POST. It checks a 401 Bearer
challenge's `resource_metadata` URL first, then the path-aware and root RFC 9728
well-known URLs. If a document is found, its `resource` must name this server (see
below) and the first `authorization_servers` entry supplies the issuer. The vault checks
path-aware then root RFC 8414 metadata and requires exact issuer equality. If no
protected-resource document exists, it uses root RFC 8414 metadata on the
server's origin. A challenge `scope` takes precedence over space-joined protected-
resource `scopes_supported`; when neither is available, no scope is sent.

<a id="names-an-mcp-server-may-give-itself"></a>
**Names an MCP server may give itself.** The `resource` in a server's document follows
the address rules above. The vault compares it with the server URL as parsed URLs and
accepts two names:

- The same address: scheme, host, port, path and query are equal. One slash at the end of
  the path doesn't count, so `https://host` equals `https://host/`.
- The whole server: the server URL's origin, with an empty path or `/` and no query. For
  example, `https://mcp.example.com/mcp` may name itself `https://mcp.example.com`. The
  document must come from `/.well-known/oauth-protected-resource` at that origin, after
  redirects. If a document from another place names the origin, the vault fetches the
  origin's own document. That one must also name the origin, with the same first
  `authorization_servers` entry, and the vault then uses it instead of the other one.

The condition protects servers that host several tenants under different paths. A tenant
can point the 401 challenge at a document of its own that names the whole server, and a
token for that name would open the other tenants' data. Only the server itself controls
the well-known place at its origin. Every other name is refused as `discovery_failed`
(permanent): another host, scheme or port, a sibling or longer path, a parent path that
isn't the origin, another query, userinfo or a fragment.

The vault only sends a code to the server that issued it (RFC 9207). If the callback
carries `iss`, it must equal the issuer exactly. If the metadata says
`authorization_response_iss_parameter_supported: true`, `iss` must be there. Otherwise
the session ends as `callback_invalid`, and the code isn't sent to anyone. This applies
to generic and hosted MCP sign-ins, to signing in again and to asking for more access.
A server that doesn't announce `iss` is checked before the browser opens: its
authorization and token endpoints must belong to the same site as its issuer. The same
site is the same host, or two hosts under one name that a customer can register,
according to the pinned [Public Suffix List](#public-suffix-list-and-crate-capabilities).
The one exception is Dropbox: the issuer `https://www.dropbox.com` may use the token host
`api.dropboxapi.com`. Another site is refused as `discovery_failed` (permanent), before
a client is registered.

These checks can't detect a hostile server that sends the browser on from its own
sign-in page to another service, if that other service never sends `iss`.

On each start, including a replacement, the vault uses
`https://account.cortexkit.io/oauth/mcp-client-v1.json` as the public `client_id`
without registration if the authorization server advertises
`client_id_metadata_document_supported: true`. Before using the document, the
vault fetches it without redirects and checks its exact bytes against a pinned
digest. Otherwise, the vault registers a public client if `registration_endpoint`
is advertised, or refuses with `registration_unsupported` if neither is offered.

Some servers that offer both ways compare the callback address literally and refuse the
document, because its loopback callback names no port (RFC 8252 section 7.3 tells them to
ignore the port). If a server offers both, the vault therefore asks its authorization
address once before the browser opens, with a state and challenge that it doesn't use
again, no cookies and no redirect followed. After a 4xx answer other than 408 and 429 it
registers a public client with this sign-in's exact callback; if that fails, too, it goes
on with the document. Any other answer, or none, keeps the document. A refusal in the
browser or at token exchange does not trigger a retry with dynamic registration. Existing
records keep their client until replaced.

<a id="registration-refused"></a>
Some services register only programs they have approved. If the registration endpoint
answers 400, 401, 403 or 422, `login.start` refuses with `registration_refused`
(`permanent`), because trying again doesn't help. This also applies to the hosted MCP
providers. Any other failed registration is `login_start_failed` (`transient`).
`ck auth login` prints the same message, followed by the HTTP status.

Both paths use an authorization code and PKCE S256. Dynamic registration uses
`token_endpoint_auth_method: "none"` and the same loopback redirect as the token
exchange. Authorize, token exchange and every refresh carry one OAuth `resource`: the
name that the server's document gives, in the server's own spelling, because the
authorization server compares it with the name it knows. Without a document, it is the
exact server URL from `login.start`. The record's visible `resource`, in every listing and
event, is always that exact server URL, so that other programs find the login by it. If
the server's name is spelled differently, only the sealed record keeps it, and no reply
shows it. A record without a kept name refreshes with its server URL. The hosted MCP
providers send their pinned `resource`.
The `oauth` record uses provider `mcp`, `auth_method: "oauth"` and the `connector`
and `mcp-native` groups. The sealed record keeps the server URL, the server's own name if it is spelled
differently, the issuer, token endpoint and client id, plus
any secret returned by registration. The public client does not send such a
secret. Refresh uses that recorded endpoint and name without rediscovery.
`invalid_grant`, `invalid_client` and `unauthorized_client` latch `needs_reauth`: the
client was registered for this login alone, so a server that has forgotten it won't
accept it again. The same applies to the hosted MCP providers. Other refusals and
transport errors are transient.

A generic MCP server may leave out the refresh token. The login is stored without one
and isn't renewed. With `expires_in` it has a known end (`token_ends_at_ms`), after which
it needs a new sign-in. Without `expires_in` it has no known end and works until a
consumer reports that the server refused the token. A hosted MCP provider that leaves
out the refresh token ends the sign-in as `provider_error`.

The token's only receiving host is the server URL's host, not the authorization host.

| Generic MCP start refusal | Class | Meaning |
|---|---|---|
| `address_refused` | permanent | A URL or discovery redirect violates the address rules. |
| `registration_unsupported` | permanent | Neither client document support nor a dynamic `registration_endpoint` was advertised. |
| `registration_refused` | permanent | The registration endpoint answered 400, 401, 403 or 422. Message: "This service only lets in programs it has approved, and CortexKit isn't one of them yet." |
| `mcp_client_document_changed` | permanent | The hosted client document did not match the pinned digest. |
| `login_start_failed` | transient | The hosted client document could not be fetched in full, or did not return HTTP 200. Or registering the client failed in another way than `registration_refused`. |
| `pkce_unsupported` | permanent | `code_challenge_methods_supported` did not include `S256` or was absent. |
| `discovery_failed` | permanent | Metadata was malformed, mismatched, missing required data, or refused by the server; or the sign-in page or token address belongs to another service than the server's issuer. The `message` tells the two apart. |
| `discovery_failed` | transient | The discovery request failed at the transport or returned HTTP 5xx. |
| `id_in_use` | permanent | The id is already held by a different credential; give a different id. |

There are at most four starting, live or committing sessions per vault. A
refused start leaves no session or held slot. A device start waits for the
provider's authorization reply for at most five minutes. It refuses failure
or a missing usable verification URI after driver normalization; the OpenAI
driver supplies its fixed URI even when the provider omits that field. If a
browser listener cannot be set up and there is no code-display redirect,
start refuses with `login_port_busy`.

### `login.complete`

Params: `{session, callback?, key?}`. For `loopback` and `paste`, pass only the
callback string (a loopback session also accepts paste). For `key`, pass only
the key string. A device session does not take input through this method.

A callback must carry the session state. A nonempty code with matching state
is accepted, including the short pasted `code#state` form. An `error` with
matching state and no code is accepted and ends the session as `provider_denied`;
an error alongside a valid code does not override the code. An invalid paste
returns `callback_invalid`, leaving the session live. Invalid listener input
is ignored and does not end the session.

Acceptance returns `{}` under `result`, not the outcome. The listener and
`login.complete` share one input claim; only one can trigger an exchange. After
that claim, `login.complete` returns `login_session_closed`. Watch for the outcome.

### `login.cancel`

Params: `{session}`. The success result is `{}`. On a retained terminal session,
cancel succeeds and does not change the outcome. A live session ends as
`cancelled`; cancel, expiry or route close before the commit claim prevents
the deposit. After the claim the commit finishes; route close then prevents
delivery and retention of its outcome, not the write.

Live sessions other than device expire after five minutes. A device session
uses the provider's `expires_in` (900 seconds when absent), which is the time to
approve. An approval that came in time still gets up to 30 seconds per provider
request to become a login, also when `expires_in` ends meanwhile. Too slow an answer
to such a request ends the session as `provider_error`. Terminal entries
keep only the outcome, not the port, slot or secrets. At most four are retained
per route, oldest evicted first. Route close or rebind drops that route's
entries. An evicted, never-issued or other-route id is `login_session_unknown`.

### `login.watch`

Params: `{session}`. The stream uses the request's correlation id. For a live
or committing session, the vault sends `waiting` and then the terminal event.
A retained ended session sends only the terminal event. Data frames are
`StreamData` with one of these bodies (not wrapped in `result`):

- `{"event":"waiting"}`
- `{"event":"done","id":…, "identity":{account_id?,person_id?,org_id?,email?,org_name?},"notes":[…]}`,
  after a key replacement also with
  [`automations_kept` or `automations_waiting`](#keeping-automations-on-a-replaced-key)
- `{"event":"failed","reason":<code>}`; with reason `scope_not_granted` also
  `"missing_scopes":[…]`, sorted; with reason `account_changed` also `message` and `detail`,
  see **Another account** under [`login.start`](#loginstart); with reason `store_error` also `message` and `detail` when
  the id now belongs to a login on another computer

The terminal event is followed by an empty `StreamEnd`. A second watch on the
same session ends the first with `StreamEnd`. A transport `CANCEL` ends a live
watch with the same terminal `ERROR` as `auth.watch_scoped`, without cancelling
the login session. Login watches do not count toward the vault's one inventory
watch per route (shared by `auth.watch_scoped`, `connectors.watch`,
and `bot_grants.watch`). `done` always includes `identity` and
`notes` (possibly `{}` and `[]`);
absent identity fields are omitted. Identity comes from the deposited record.
The closed list of notes is ordered as follows:

1. At most one key-check note: `key_unvalidated` for an unvalidated provider
   row, otherwise `key_check_incomplete` for a validation warning or
   `key_unchecked` for an unchecked outcome.
2. `plan_unavailable` if Anthropic plan detection failed.
3. `long_lived_not_granted` if Claude sign-in requested a 1-year token but successfully
   deposited a refreshing login instead. The provider grant did not qualify as long-lived:
   it was shorter than 300 days or its deadline did not fit in a signed 64-bit Unix
   millisecond timestamp. The fallback needs a nonempty refresh token; a refused exchange
   produces `failed`, not `done` with a note.
4. `media_dropped` if the vault omitted the default `media-provider` group at
   key deposit because the recorded setting was `"ask"` and the session did
   not carry `media: true`.
5. `provider_ids_failed` if adding default provider ids failed after deposit;
   otherwise `no_provider_ids` if no ids were resolved to add and the deposited
   `llm-provider` record has no ids. A failed metadata read omits that note.

A failure to add ids after deposit does not undo the deposit. Failure reasons
carry no diagnostic text or class, except for `account_changed` and the `store_error` of an id
that lives on another computer:

| Reason | Meaning |
|---|---|
| `cancelled` | The session was cancelled. |
| `expired` | The session deadline or a device `expired_token`. |
| `provider_denied` | An accepted OAuth denial or a device `access_denied`. |
| `account_changed` | The person signed in with another account than the saved one, or the saved login doesn't say whose it is, and the start had no `replace_account: true`. Nothing was saved. |
| `callback_invalid` | The token endpoint rejected the accepted code, or an MCP callback came from another server than the one the sign-in was started with. In the second case the code was not sent. |
| `key_rejected` | The provider gave the answer that it gives for a wrong key. A 401 or 403 with another meaning, such as a key with limited permissions, saves the key with the note `key_check_incomplete`. |
| `connect_ref_bound` | A live key took the connection reference before this session could save. |
| `exists` | A credential appeared before a create-only deposit. |
| `kind_mismatch` | A replacement would change the credential kind. |
| `provider_error` | The provider request, reply or post-token step failed; this includes three consecutive failed device polls. |
| `store_error` | Provider-id resolution or the deposit failed. |

#### Errors

An admitted refusal is a `Response` with `result.error.{code, class, message}`.
These fixed messages belong to the login methods; the `operator.op` messages
are listed separately in § 20. A refused `login.watch` does not open a stream.

| Code | Class | Fixed message |
|---|---|---|
| `invalid_params` | `permanent` | The login parameters are invalid. |
| `connect_ref_bound` | `permanent` | This connection already has a key. |
| `exists` | `permanent` | A credential already exists for this id. |
| `credential_id_is_remote` | `permanent` | Not fixed: it names the computer that holds the login and the way on. `error.detail` names the computer for the app. |
| `login_provider_unknown` | `permanent` | The login provider is unknown. |
| `login_provider_unsupported` | `permanent` | The provider does not support desktop login. |
| `provider_required` | `permanent` | The vault cannot tell which provider signs in to this id; name the provider. |
| `login_session_unknown` | `permanent` | The login session is unknown. |
| `login_session_closed` | `permanent` | The login session no longer accepts input. |
| `login_session_limit` | `transient` | Too many login sessions are active. |
| `login_port_busy` | `transient` | The local login port is unavailable. |
| `provider_error` | `transient` | The provider could not start device login. |
| `login_start_failed` | `transient` | The vault could not start login. |
| `registration_refused` | `permanent` | This service only lets in programs it has approved, and CortexKit isn't one of them yet. |
| `callback_invalid` | `permanent` | The login callback is invalid. |

The typed `provider_error` refusal is specific to device authorization in
`login.start`; later provider failures arrive as watch events. A start-time
vault read, entropy or transport setup failure is `login_start_failed`.

### Producer-generated desktop samples

`crates/credentials-module/tests/fixtures/desktop-vault-actions-v1/` contains
`desktop-vault-actions.json` and its `SHA256SUMS`. The JSON names each sample's
method or outcome; each captured frame has a `frame` type and a `body`. A
`null` body for `StreamEnd` represents zero bytes, not a JSON `null` on the
wire. The sample container is not itself a wire response.

The corpus includes each allowed operator success, one refused body and a carrier
`Error` for an unstamped call to `operator.op` and each login session method.
The operator refusal captures cover `invalid_params`,
`op_version_unsupported`, `not_found`, `invalid_plan_tier`, `invalid_provider_id`,
`declared_grant`, `policy_root_protected`, `github_app_companion_protected`,
`gateway_fixed`, `condition_home_owned`, `transfer_key_protected`,
`invalid_category_name`, `invalid_principal`, `transfer_key_reserved`,
`fleet_key_reserved`, `bus_key_reserved`, `fenced` and `store_error`, in
addition to `operator_op_not_allowed`. Other mapper codes, including
`member_grant_sharing_switch` from member-grant revocation, have no capture:
no allowed body reaches them on a fixture vault.

The login captures include all start modes (both forms of device reply), each
typed login refusal, and live watch streams ending in `done` (with and without
notes) or one of the nine failed reasons. The vault uses synthetic inputs and
provider replies, and session ids come from injected test entropy. Captures
replace the public random OAuth query values and one wall-clock grant
timestamp with fixed sample values; no secret inputs are included.

Regenerate both files from the handlers; do not edit the JSON or hashes by
hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib login_daemon::tests::desktop_samples::desktop_vault_actions_samples_are_producer_generated_and_pinned -- --exact --nocapture
```

Apply `desktop-vault-actions-samples-v1` only after the handlers and samples
are on master and CI is green. The tag is immutable once created.

The additive `crates/credentials-module/tests/fixtures/desktop-vault-actions-v2/`
directory records `admin.remove` replies after confirmation, a person's decline,
and unavailable operator presence. The v1 corpus is unchanged. To regenerate
the v2 file and its checksum:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib desktop_vault_removal_samples_are_producer_generated_and_pinned
```

## 22. Desktop key creation (`gateway.create`, `apikey.create`, `key.create`)

Both are create-only mutations on the trusted desktop route (§ 20). Without
the daemon's `operator_app` stamp the caller gets an `operator_carrier_required`
route `Error` before parameter validation or lookup. A person confirms in the
app; no approving-device signature is needed. The key is a string sent on the
local route. The vault does not echo it or run a live check.

Params are closed JSON objects. Unknown fields, including fields in `auth`, or
the wrong shape or types give `result.error {code:"invalid_params", class:"permanent"}`.
Success is `result {id, incarnation}` for the new row. A taken id gives `exists`
without replacing the record. These refusals leave the vault unchanged. Both
writes use the same `operator_app:alfonso-desktop` audit actor as desktop actions.

### `gateway.create`

Send `{vendor, name, base_url, auth: {header, scheme}, headers, key}`, with
`headers` an object mapping fixed-header names to values (use `{}` for none).
The vault derives `apikey:<vendor>-gw-<name>` and provider id
`<vendor>-gw-<name>`. It lowercases the address scheme, host, and header names,
removes trailing slashes, trims fixed-header values, and sorts the fixed headers
by name, as `ck auth` does. The address must be an API root: `https`, or `http`
only on `localhost`, decimal IPv4 loopback (`127.x.x.x`) or `[::1]`, at most
512 bytes, with no user info, query, fragment, or percent escapes. A URL ending
in `/messages` or `/v1/messages` is refused.

The existing `admin.gateway_create` transaction saves the key and fixed settings,
adds group `llm-gateway` and the derived provider id, and records the `put` and
`gateway_create` audit rows. The new row appears in `connectors.list` (§ 16).
The existing validator's `invalid_gateway_settings` refusal is a permanent
`result.error` with a `rule` field: `credential_id`, `base_url`, `base_url_path`,
`base_url_length`, `auth`, `header_count`, `header_name`, `header_value`, or
`provider_id`. The admin-only `kind` rule cannot be reached because the desktop
operation always constructs a static API-key record. See the
[admin gateway rules](#company-ai-gateway-credentials) for validation details.
A key that is empty after trimming gives the permanent refusal `empty_key`
with `message: "Enter the API key."` before any store work.
If Model Catalog says that no model uses gateway keys of this vendor yet, the reply also has
`"gateway_model_coverage": "none"`. The key is saved all the same.

### `apikey.create`

Send `{name, key, media?}`. `name` is `provider` or `provider:label`, as accepted by
the `ck auth` API-key naming prompt. The provider and optional label are nonempty
and do not contain whitespace or control characters; the provider cannot contain
`|`, and a label cannot contain another `:`. The vault derives `apikey:<name>`.

The reserved service `mcp-remote` requires a label of the form
`<host part>-<8 lowercase hex>`. The host part is 1–55 ASCII bytes drawn from
`A–Z`, `a–z`, `0–9`, `.`, `_` and `-`. For example,
`mcp-remote:example.com-0123abcd` is a valid name. The desktop builds the label
from the sanitized server host and the first eight hex digits of the SHA-256
digest of the exact server address. The vault checks only the label shape;
Service Connections checks the hash against the address.

| Permanent refusal (`result.error.code`) | Meaning |
|---|---|
| `invalid_params` | Malformed request, including `media` present but not a boolean. |
| `invalid_name` | The name fails the CLI naming rules; `message` carries the CLI's rule text. |
| `gateway_name` | The provider segment contains `-gw-`; use `gateway.create`. |
| `catalog_provider` | The provider is a catalog API-key offering, with or without a label. `login_id` names the catalog offering to open instead. |
| `empty_key` | The key is empty after trimming. The vault replies before any store work with `message: "Enter the API key."`. |
| `exists` | The derived id is already taken. A create never replaces the existing key. |

The normal static-key `put` create applies any saved categories and provider ids
for that service in the same transaction, including the `set_providers` audit row
when ids are applied. The vault gives `mcp-remote` keys the `connector` group by
default, with no provider ids and no operator setup. It is not a catalog API-key
offering, and `ck auth provider set --service mcp-remote` refuses the built-in
name. Other unregistered services have no groups or provider ids. Creating a key
does not change provider registration.

The result is `{id, incarnation, media_dropped?}`. For a registered service
whose defaults include `media-provider`, `"ask"` keeps that group only for
`media: true`, even though the service has no `login.providers` row. Omit
`media` to decline the group at `"ask"`; at `"automatic"` the defaults are
unchanged. The result includes `media_dropped: true` only if the vault
actually dropped the group, and otherwise omits it.

`desktop-key-create.json` in `crates/credentials-module/tests/fixtures/desktop-vault-actions-v1/`
records both handlers, including the unstamped refusals and a named key's inventory
row without groups. Regenerate it with the desktop samples command above.
`crates/credentials-module/tests/fixtures/mcp-remote-key-v1/` records the remote
MCP key create, its connector inventory and scoped replies, and refusals for
invalid names and a duplicate create.
The [local MCP server key samples](../crates/credentials-module/tests/fixtures/local-server-key-v1/)
record the Desktop create for a server environment variable, the duplicate and
gateway-name refusals, and the inventory row without groups.

### `key.create`

Like `apikey.create`, this mutation requires a local route with the daemon's
`operator_app` stamp (§ 20). Send the closed object
`{provider, label?, fields, connect_ref?, replace?, media?, items?, this_computer_only?}`. The label is 1–64
bytes of `A-Za-z0-9._-`. The connection reference is 1–128 bytes of
`A-Za-z0-9._:-`. It cannot be combined with `replace: true`; optional
members cannot be `null`. `items` is valid only on replacement and is required
when replacing a synced name.

With `token-key-local-create/v1` in the vault's provided capabilities, a standalone
App Store Connect creation can include `this_computer_only: true`. The vault sets
and audits the mark before preparing any sync item, in the same transaction as
the key. The success reply is unchanged. Check the mark on the returned incarnation
in `connectors.list`. Omit the field for normal creation. `false`, `null`, another
provider, a connection reference or replacement with this field gives
`invalid_params` (permanent). Never retry a local-only save without the field.

`fields` contains exactly the names advertised by `login.providers`. For App
Store Connect, `issuer_id` is a lowercase hyphenated UUID and `key_id` is 10
uppercase ASCII letters or digits. `private_key` is the UTF-8 text of a PKCS#8
P-256 PEM-encoded private key, not a local file path; the vault signs a test
input without making a token. The result never echoes input values or decoder
diagnostics.

The result is `{id, incarnation, media_dropped?, automations_kept?, automations_waiting?}`.
The automation counts are described under [keeping automations on a replaced key](#keeping-automations-on-a-replaced-key).
The optional boolean `media`
follows the same create rule as for `login.start`: at `"ask"` only `true` keeps
a default `media-provider` group, and at `"automatic"` the default groups are
unchanged. The result includes `media_dropped: true` only when the group was
dropped. Replacement keeps the stored groups regardless of `media`.

Creation derives the catalog's default id with `:<label>` appended if present
and saves the field set and provider ids in one transaction. Token keys have
no default groups. With `replace: true` the transaction
requires an existing token key, assigns a new incarnation, and drops its kept
tokens. The operation audits `Put` on create and `Overwrite` on replace, with
`conn-<channel>` as actor. The first flow-usable entry created with a given
`(provider, connect_ref)` pins that pair and binds any approved grants for it
in the same transaction. Each newly bound grant adds one `FlowGrantBind` row
with the same actor. A later creation with the same pair is refused if the
binding is live, before checking the id for `exists`. This writes no
credential, binding, provider ids, audit row or sync item. If the binding is
dead, the new key takes the reference and only grants without a pin are bound.
Creation without a reference and replacement do not create a binding; a confirmed replacement can move an
existing pin to the new incarnation. The operation does not mint a token or write a
`TokenKeyMint` audit row.

| Permanent refusal (`result.error.code`) | Meaning |
|---|---|
| `invalid_params` | Malformed request (including non-boolean `media`), invalid label or connection reference, or reference combined with replace. |
| `unknown_provider` | The provider is not in the catalog. |
| `wrong_provider_mode` | The provider does not offer a multi-field key. |
| `invalid_fields` | A field name is missing or extra. |
| `invalid_field` | A field value is invalid. The `field` member names only the catalog field. |
| `connect_ref_bound` | The flow-usable key's connection reference already has a live binding. |
| `exists` | Creation would occupy an id already held by any kind of record. |
| `not_found` | The id is absent, is not a token key when replacing, or the supplied reviewed sync set is no longer current. |
| `statement_outdated` | A replacement without `items` names a token key that exists and is synced. Nothing is changed. |
| `sync_update_needed` | A newer vault changed the synced name; this computer must be updated first. |
| `sync_conflict_unresolved` | A reviewed replacement would remove different live values; resolve them first. |

The current [desktop samples](../crates/credentials-module/tests/fixtures/token-key-v1.1/README.md)
show an ungrouped token key. The original `token-key-v1` recordings are unchanged.

The [vault safety settings samples](../crates/credentials-module/tests/fixtures/vault-safety-settings-v1/README.md)
record `login.providers` at both settings and both media choices at `"ask"`
through `login.watch` and `apikey.create`.

## Unsigned desktop samples

Every approval from the trusted desktop asks "Verify it's you"
([Desktop-confirmed answers](#desktop-confirmed-answers)). A paired desktop signs with
its device key. The vault takes no approval without one of the two: with
`secret.desktop_confirm` off, `secret.approve`, `access.approve` and
the `secret.delete` commit answer the uniform `not_found` on the trusted desktop route,
before any write or parameter diagnosis.

These published sets also hold approvals that an earlier vault took from the trusted
desktop with an all-zero `device_fingerprint` and neither of the two. They keep their
bytes, but no vault answers that way any more:

- `crates/credentials-core/tests/vectors/desktop-dev-approval-vectors-v1/` and `-v2/`: all
  approvals, and in `refusals.json` the `signature-present` and `wrong-fingerprint` cases.
  The other refusals still stand;
- `crates/credentials-module/tests/vectors/desktop-secrets-v1/delete.commit.development.json`
  and `crates/credentials-module/tests/vectors/secret-home-desktop-v1/home.development.json`;
- the `approve_development_*` cases of
  `crates/credentials-module/tests/vectors/vault-access-approval-vectors-v1/`, and the
  envelopes of its `grant_unusual_strings` and `grant_without_computer` statements.

An audit row from such a vault names the approver `desktop-development`, or the operation
`secret_dev_desktop_approvals_set` for the switch that allowed it. Both stay readable, and
the audit chain still verifies over them.

The trusted desktop Secrets page samples (list, put, revoke, the delete statement and
refusals) are in `crates/credentials-module/tests/vectors/desktop-secrets-v1/`.
Regenerate them through the real routes with `CK_EMIT_SECRET_VECTORS=1` and the
`desktop_secrets` test filter.

## Desktop-confirmed answers

`secret.desktop_confirm` is on unless somebody turned it off
([Switch defaults](#switch-defaults)). Change it with
`ck auth secret desktop-confirm on|off|status`. A write is
`admin.secret_desktop_confirm_set` with `{v:2, enabled:true|false}` on the existing
authenticated admin path, audited as `secret_desktop_confirm_set`. Repeating the
current value writes nothing.

With the switch on, the vault admits a desktop answer only on the trusted desktop
route (§ 20), captured when the frame arrives.
Only `secret.approve`, `access.approve` and the `secret.delete`
commit can submit a single envelope on this path. Use the same canonical envelope
and fields as the phone, except omit `signature_b64url`: params are exactly
`{envelope_b64url}`, with an
optional `card_ref` only on `secret.approve`. For a `secret.approve` that the app signed
itself, see [below](#an-answer-that-the-app-signed). A desktop on a vault whose Fonso
secrets live elsewhere gets `secret_home_elsewhere` with `remedy_member` before
any prompt. In fleet mode that vault serves all three itself. `device_fingerprint` is the 32 hex characters in the vault's own
`federation.self_member` (`fed-computer:<32 hex>`); another fingerprint is
`approval_invalid`, and a missing self member is `secret_setup_incomplete`.

With the switch off, the stamped route gets the uniform `not_found`. Signed phone answers keep their existing behavior.

Read `desktop_approval` from `secret.home` on the home vault before offering an
approval. If its `mode` is `off`, do not submit a desktop approval. Otherwise,
send exactly one request per press with its `device_fingerprint`; do not retry
with another fingerprint.

The vault reads and checks the pending request(s), then asks the daemon on
channel 0 to `operator.confirm` with `summary`, `route_channel` and
`route_epoch`, using the incoming client route's channel and epoch. It sends
neither `kind` nor `operation`. The vault holds no SQLite transaction open while
the person answers. Only `{"op":"operator.confirm","outcome":"confirmed"}`
allows the vault to proceed. It rechecks admission and the requests in the
shared approval transaction; for example, a request consumed or expired while
waiting gets the normal refusal, with no writes. The vault withdraws an unanswered
question as soon as a yes would come too late: when one of the requests ends, or when the
submitted envelope is more than 120 s old. The reply is then the same refusal that such a
late yes gets. An exact single-envelope resend returns
the stored reply without another prompt: for [`secret.approve`](#secretapprove) and the
`secret.delete` commit as long as that section says, and for `access.approve` within
the 120 s issue-time window.

The prompt is a single line of 1–200 Unicode scalars, without leading or trailing
whitespace, control, zero-width or bidi characters. It is built from the stored
requests, never from a caller's label. The vault can look up a
[Fonso's name](#a-fonsos-name-in-the-prompt) or, for a v3 delete, the
[target computer's name](#confirming-a-delete-on-another-computer). Long display
names are shortened with `…` while preserving the fixed wording. For a single
envelope with several secret-use or local-name delete items, list names in envelope
order without duplicates. The prompts are:

| Card | Sentence |
| --- | --- |
| Secret (including local program or SSH signing) | `Allow {who} to use the secret {name} {duration}.` The stored Fonso id supplies `{who}` when present, with the Fonso's name if the vault finds it: `Balcony (agent …d01e)`; otherwise the stored scope owner with `reserved:` removed. `{duration}` is `once`, `for an hour`, `for a day` or `until you revoke it`. If the permission also covers the Fonso's workers, `{who}` is followed by `and its workers`. |
| Saved login whose yes also covers [signing in](#signing-in-with-a-saved-login) | `Allow {who} to sign in to {websites} with the secret {name} {duration}.` Several websites are joined with commas and a last `and`. If the list doesn't fit, the sentence says `{n} websites`. |
| Batch of secret-use requests | `Approve {n} requests from {who} to use {k} secrets {duration}: {name}, {name}, …` For one secret, `one secret`. `{who}` is as above, or `the automation {flow id}`. Requests from several say `from {m} different askers`, followed by `and their workers` if all of them include workers, or `, some with their workers,` if only some do. `{duration}` is `once`, `for an hour`, `for a day` or `until you revoke them`; it is left out for automations. The number of secrets counts each name once, also when the list of names is shortened. If the yes also covers signing in, that stands before `{duration}`: `and sign in with them` (`with it` for one secret) when it does for every request, otherwise `and sign in with {login}, … and {login}`, or `and sign in with the logins among them` if the whole sentence would be too long. |
| Single flow | `Allow the automation {flow id} to use the secret {name}.` |
| Connect a key to a flow | `Allow the automation {flow} to use the {provider} key you connect to it.` |
| Plugin approval | `Approve the plugin {display name} with {n} permissions.` If no display name was stored, use the stored final name. |
| Added access | `Give {principal's plain name} {operation} access to {selector}.` |
| Single delete | `Delete the secret {name} and its {n} grants.` Count live grants, in fleet mode also this computer's fleet permissions that the [deletion ends](#deleting-a-secret-ends-its-permissions), as `secret.list` shows them. |
| Batch delete | `Delete {n} secrets and their {g} grants: {name}, {name}, …` Count live grants as above, across all targets. A delete envelope that includes a use item is refused before prompting. |
| Delete a password saved on another computer | `Delete all synced copies of the saved password {name} for {computer}?` Only one v3 item is allowed. Show the target's [name, id or both](#confirming-a-delete-on-another-computer). |

<a id="a-fonsos-name-in-the-prompt"></a>**A Fonso's name in the prompt.** After the checks and
before the prompt, with no transaction open, the vault asks Agents and Projects
(`agent.fleet_identity`) for the name of the Fonso with the stored id. The rules are the ones
of the [approval key's question](#this-computers-approval-key-in-the-vault): the name and the
last four characters of the id, `Balcony (agent …d01e)`, or the whole id
(`agent_…`) when there is no answer within two seconds, when the id isn't listed, when another
Fonso has the same name and ending, or when the name isn't fit for the sentence. A failed
lookup never refuses or changes an approval. The last four characters are never shortened. The
request can't supply a name, and what the vault stores, signs and writes to the audit log stays
the full id.

| Daemon refusal | Vault reply |
| --- | --- |
| `operator_declined` | `approval_declined`, class `permanent`, with `reason`: `person`, `backoff` (also `retry_after_ms`), `route_closed`, `caller_cancelled` or `module_closed`. |
| `operator_presence_unavailable` | `approval_unavailable`, class `transient`, with `reason`: `no_presence`, `timeout`, `module_limit`, `queue_full`, `queue_wait`, `provider_stuck`, `unsupported_platform` or `provider_error`. |
| `operator_summary_invalid`, `operator_request_not_permitted` | `store_error`; the vault logs a warning naming the daemon code, not the summary. |

Daemon refusals write nothing; the card stays answerable. Existing grant rows
are tied to the audit row that names the approval authority through the envelope
hash. The audit actor is `desktop_confirmed:fed-computer:<32 hex>`, distinct
from the paired-device actors. Logs omit the summary, names and
envelope.

### An answer that the app signed

For a card with several signed things the desktop app asks the person itself, once, and
signs the whole [list](#one-signature-for-a-whole-card) with this computer's approval key. The
vault must not ask a second time. So on the trusted desktop route the app sends
`secret.approve` with exactly `{envelope_b64url, signature_b64url, digests}` and an optional
`card_ref`, and the vault decides by the signature alone.

- `device_fingerprint` in the envelope is the SHA-256 of the approval key that Connected
  Devices reports for the app on this computer. It is not the computer's id that the unsigned
  form uses.
- The key must count in the vault's key book, by the same rules as for a signed grant record.
  A removed key gets `pairing_revoked`, a key the vault doesn't know `approval_key_unknown`.
- The key of a paired device is refused with `approval_invalid` on this route, although it may
  answer on its own.
- Whatever is wrong, the vault refuses. It never asks the person instead and never treats the
  call as an unsigned one. `signature_b64url` without `digests`, or `digests` without
  `signature_b64url`, is `invalid_params`.
- Before the switch to fleet permissions the answer is `approval_invalid`.
- The same switch governs this form: with `secret.desktop_confirm` off it gets the uniform
  `not_found`. Admission to the route and `secret_home_elsewhere` are as for the unsigned form.

The audit actor is `desktop_signed:fed-computer:<32 hex>`.

### `secret.approve_batch`

A trusted desktop route with `secret.desktop_confirm` on may submit
`{"items":[…]}` containing 1–32 items. Each is
`{"kind":"flow","envelope_b64url":"…","card_ref":"…"}` (the `card_ref` is optional)
or `{"kind":"access","envelope_b64url":"…"}`. No other keys are accepted. With the
switch off or on any other route, including phone routes, this
operation gives uniform `not_found` before parameter validation.

Each flow item has one canonical approval envelope with `decision:"allow"`,
`duration:"version"`, `grant_expires_at_ms:0`, and exactly one `ApprovalItem` for
a flow request (Fonso secret v1–v3, `cred`, or `connect`). Each access item has one
canonical `access.approve` allow envelope. The vault rejects manifest envelopes and
envelopes scoped to a Fonso. The vault checks the grammar and duplicates for the entire
batch first, returning transport `invalid_params` on a fault. A duplicate is the
same request ID, the same flow identity and Fonso secret name, or the same flow
identity and provider for `cred`/`connect` items. Fonso secret and entry grants
do not conflict with each other.

Next, the vault performs the normal single-approval checks in input order,
returning the first refusal (such as `approval_invalid`, `already_decided`,
`expired`, `grant_conflict` or `credential_replaced`) without writing or showing
a prompt. A batch never answers with a stored approval reply.

There is one `operator.confirm` with no `kind`. When all items have the same
signed name, the summary is `Approve 1 vault permission for <name>` or
`Approve <N> vault permissions for <name>`. Otherwise it is
`Approve <N> vault permissions`. The name is the signed `flow.flow_id` or the
plugin name displayed for single access approval. The same 200-scalar limit and
shortening rules apply. `approval_declined` and `approval_unavailable` have the
same meanings as for single approvals.

On confirmation, the vault rechecks and applies the items in one write transaction.
If an item is no longer valid, `approval_stale` (permanent) rolls back the entire
batch: no grants, request consumption, decisions (including `failed`), or audit
rows are added. Otherwise all items apply with their normal audit rows and the
reply is `{"status":"approved","applied":N}`. An unanswered question is withdrawn, with the
reply `approval_stale`, as soon as one item's request ends or its envelope is more than
120 s old.

Recorded handler replies in
`crates/credentials-module/tests/vectors/desktop-confirm-v1/` use the
`secret-home-desktop-v1` sample format with one extra field, `summary`. It is
`null` when the vault sent no prompt.
