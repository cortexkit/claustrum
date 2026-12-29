# Delayed grant revocation inventory

This inventory describes the pre-revocation implementation at `7f97791f`. The
permission-management list is not an authorization view. In particular, expiry,
filters, display failures and local narrowing can hide a stored permission without
excluding its ID from delayed removal. References below are repository paths and
function names at that base. Paths starting with `core/` and `daemon/` stand for
`crates/credentials-core/src/` and `crates/credentials-module/src/` respectively.
`aft` is the supervised local-program module, the only module admitted to the
sudo and SSH routes.

## Stored families and listed identities

| Family | Stored row and provider ID | `permissions.list` and structural exclusions | Grant-time source and provenance |
| --- | --- | --- | --- |
| Credential operation | `read_grants`: `(principal_kind, principal_id, selector_kind, selector, operation)`; `cg_` plus the tuple fingerprint (`core/store_credential_permissions.rs::credential_permission_id`) | Unfiltered listing; only `reserved` and `enrolled` principals. Exact `signing:` and `kem:` selectors and exact IDs in `module-runtime` (including remote category projection) are excluded by both listing and direct revoke. Category and audience are not blanket exclusions. | `created_at_ms`; card, operator, built-in/default, legacy-unproved. |
| Agent/worker secret | `secret_grants` with `local_use IS NULL`; stored `grant_id` | Listing joins the secret's name and incarnation and filters expired timed rows and, when provided, the agent. API-key and site-login scopes are listed, including extended scopes. A missing matching incarnation or a listing filter is not a different kind of grant ID. | `granted_at_ms`; card, legacy-unproved. |
| Agent/worker local sudo | `secret_grants` with sudo `local_use`; stored `grant_id` | Listed until used or expired, with `local_sudo` scope. `local_permission_rows` requires a matching secret or credential incarnation and applies the optional agent filter. | `granted_at_ms`; card, legacy-unproved. A stored `once` duration is not startup-gated. |
| Agent/worker local SSH | `secret_grants` with SSH signing `local_use`; stored `grant_id` | Same listing filter as sudo; `local_ssh_sign` scope. This is not a `read_grants` exact grant on a `signing:` selector. | `granted_at_ms`; card, legacy-unproved. A stored `once` duration is not startup-gated. |
| Flow secret | `secret_flow_grants`; stored `grant_id` | Unfiltered listing of the installed-flow row joined to its matching secret incarnation (`core/store_secret_approval.rs::flow_permission_rows`); no agent holder or wall-clock expiry. | `granted_at_ms`; card, legacy-unproved. |
| Flow entry | `flow_entry_grants`; stored `grant_id` | Unfiltered listing includes existing-entry and connect-on-card rows, including a NULL `credential_id`, with `granted_at_ms` and optional `card_ref` (`core/store_flow_entry_release.rs::entry_permission_rows`). No agent holder or wall-clock expiry. | `granted_at_ms`; card, legacy-unproved. |
| Fleet bot group | `fleet_accepted_grants`, one permission pair `(grant_id,row_key)` per verified group; `fleet:<row_key>` aggregates pairs | Current-fleet management projection (`core/fleet_record_guard/inventory.rs::fleet_permission_rows`). It hides unresolved, display-mismatched and display-check-failing pairs; these are not structural exclusions for the consumer. A partially cancelled group with a surviving action still counts. | `accepted_at_ms` of each record, not the listed primary's time; operator or card when recorded at the creator, otherwise legacy-unproved. |
| Fleet secret (agent secret or flow entry) | `fleet_accepted_grants`, one verified secret row per grant; `fleet:<row_key>` aggregates pairs | Own accepted grants only (`core/fleet_record_guard/secret_permission_rows.rs` and `secret_removal.rs`); inert off-target copies are never listed permission IDs or accepted records. The separate per-copy admin removal by grant ID is outside this consumer. | `accepted_at_ms` of each record; card or legacy-unproved. |

Migration 82 adds `provenance` to all five grant tables: `card`, `operator`,
`built_in_default`, `legacy_unproved` (the default). Do not infer the origin of a
legacy incarnation from its principal, scope, name, holder, or an audit lookup
key alone: the `grant:{op}:{kind}:{id}:{selector_kind}|{selector}` audit target in
`core/store_grants.rs::create_read_grant_audited_tx` is shared by all incarnations
of a credential grant tuple. The migration makes one exception for `read_grants`
(`store_grant_revocation_migration.rs::mark_operator_grants`): a row is `operator`
when the newest audit row for its target is a `grant_create` by `route-admin` or
`offline-cli`, written within a minute of the row's `created_at_ms`. Creating an
existing tuple writes no audit row, so that newest row belongs to the row in the
table. Without the exception, every permission made before the update would wait
for the bus at each start. An existing `card_ref` is useful for
display but not an operator or built-in exemption. A no-op install, including
default seeding, does not overwrite provenance. Provenance classifies only saved
lasting allows in the delayed-revoke domain. Denials, declared manifest grants,
in-call approvals and stored `once` allows are never gated. Continuing denial
fixtures for check upgrades use synthetic application state; no denial table is
added. Enrollment rows, entry objects, secret envelopes, transfer membership,
fleet held deliveries and inert copies are not permission rows in this inventory.

The provider resolver dispatches `fleet:` to the fleet inventory/removal path and
otherwise resolves the local families in `core/store_secret_approval.rs::revoke`.
Agent-filtered omission is not an exclusion. The delayed resolver must consider
stored expired grants; direct revoke's time filtering is not its rule.

## Installers and clock boundaries

These are row writers, not merely request, preparation, or settlement-envelope
writers. A fence-time fixture applies to every route that can install a permission,
including an ungated replacement. An existing row unchanged by `ON CONFLICT DO
NOTHING` is not a new incarnation and has no new install time.

| Target | Production writer | Pre-change clock and path |
| --- | --- | --- |
| Credential operation, direct/manual | `core/admin_ops.rs` `GrantCreateV2` → `store_grants.rs::grant_create_v2_approved` → `grant_create_v2_tx` → `create_read_grant_audited_tx` | `now_ms()` in `grant_create_v2_approved`, before `fenced_write_approved`. CLI/operator uses the admin path; the card path below uses access authority. |
| Credential operation, approved access/manual change | `core/store_access_approval.rs::apply_access_op` → `grant_create_v2_tx` → `create_read_grant_audited_tx` | `Decision.now` is the approving transaction's phone `op_now = clock()` or desktop `now = clock()`; both run **inside** the fence in `store_secret_phone.rs::secret_approver_operation_with_page` and `store_secret_desktop.rs::commit_desktop_approval`. |
| Credential operation, requested plugin enrollment grants | `core/store_enrollment.rs::approve_enrollment_with_requested_grants_tx` → `create_read_grant_audited_tx` | Direct operator path passes `now_ms()` sampled before `fenced_write_approved` in `approve_enrollment_with_requested_grants_approved`; a card uses `store_access_approval.rs::apply_access_op` with `Decision.now` inside the phone/desktop fence. `keep_grants` retains the exact rows already under the name; it does not copy, restamp or reclassify them. New requested tuples take the installer's provenance. |
| Credential operation, generic audited installer | `core/store_grants.rs::create_read_grant_audited` → `create_read_grant_audited_tx` | `now_ms()` before `fenced_write`. `daemon/federation/transfer.rs::ensure_transfer_key_approved` uses it for the built-in Callosum transfer-key grant; its exact `kem:` tuple is excluded from delayed removal, including after a no-op seed. |
| Credential operation, GitHub App built-in | `core/store_github_app.rs`, audited App completion → `create_read_grant_audited_tx` | The in-transaction `now_ms()` that installs the app also timestamps the exact Plexus `policy_token` tuple. The permission is listed and eligible for delayed removal, unlike the transfer-key tuple. |
| Agent secret, local SSH/sudo, flow secret and flow entry | `core/store_secret_approval.rs::{secret_approval_item_tx,secret_local_approval_item_tx,secret_flow_approval_item_tx}` and `core/store_flow_entry_approval.rs::CheckedEntryApproval::apply` | The approval installs the grant and assigns `next_secret_grant_id(tx, now)` and `granted_at_ms = now` in the same transaction. The common phone/desktop `clock()` sites above sample inside their approving fence. Device and desktop approvals share this path, including connect-on-card where the entry binding can initially be NULL. |
| Agent secret or local SSH/sudo approved by a fleet card but installed locally | `daemon/callosum_fleet/lifecycle.rs::Carrier::settle_card_answers` → `core/store_fleet_agent_answers.rs::settle_fleet_card_answers` → `settle_local_answer` | `now` in `Carrier::settle_card_answers` is sampled **before** the keybook await and separate `fenced_write`; it is passed through to `granted_at_ms`. Freshly installed rows include fleet-card local-only once/session allows as well as local-program approvals. |
| Fleet bot group and fleet secret | `core/store_fleet_record_grants.rs::insert_accepted_grant` and its three ingress paths below | The accepted record retains signed `issued_at_ms` separately from this store's `accepted_at_ms`. `delivery.rs::accepted_grant` uses `env.now`. |

Modern credential/secret sync does not install these saved permission rows:
`core/store_sync_apply.rs` applies backing items, removing grants when an agent
secret is replaced; retaining an unchanged row is not a copy. Connection changes
in `core/store_flow_entries.rs` can mark a flow-entry grant `replaced` but do not
install or retimestamp it. The Secrets switch copies live local rows to
`retired_*` tables (`core/store_secret_switch_commit.rs::secret_switch_data_step`)
and removes them from service without a reverse live-row installer. Fleet
delivery is the imported-grant path: it preserves
the signed time and has a distinct local acceptance sample. Exercise skewed
recorded time versus local install time for copied grants; fleet request folds
use the pair's recorded local `accepted_at_ms`, not the publisher's
informational time, the signed `issued_at_ms`, or another pair's primary time.

## Fleet verification, acceptance, and cleanup

Schema step 102 adds `fleet_pending_shown_revokes` as a display-only projection. A shown
grant press writes it, the fleet-scope removal intent, and the audit entry in one
transaction. The projection keeps display fields and exact record identities, not
the secret or the signed container. It confers no permission and does not complete
the signing intent. An exact target confirmation leaves only a marker until the
checked revoke is held locally. Restore the whole pre-migration store snapshot when
rolling back to the 0.8.2 vault (schema 97); it cannot open an upgraded store.

`core/fleet_record_guard.rs::FleetRecordGuard::{deliver,recheck}` run the same
`delivery::settle_held` under `with_keys`; `with_fleet_record_transaction_at`
samples the supplied clock **inside** the fenced write. The daemon supplies
`callosum_fleet::now_ms`. If the guard needs keys, it loads keys outside the
transaction and samples anew when entering the transaction that can accept. A
batch of re-evaluations in one transaction shares that transaction's sample.
The delivery window is not judged by that sample but by the container's first arrival
(`fleet_record_arrivals`), so a held grant can be accepted after its window.

| Acceptance path into `fleet_accepted_grants` | Held result and what re-evaluates it |
| --- | --- |
| Bot delivery via `delivery.rs::settle_held` → `accept_grant` | First verified eligible delivery accepts immediately. `keybook_unavailable` / `signer_unknown` retry key reads; `no_current_fleet` resolves on `fleet_name_current`, `fleet_mismatch` on `fleet_adopt` into the recorded fleet. Missing groups (`vocabulary_unknown`) resolve on vocabulary update. In grants mode the holder check can hold `subject_unknown` (bot entry/subject is missing) or `holder_not_bound` (repo holder binding is missing); subject installation and holder-binding writes recheck them. Unchecked actions hold as `vocabulary_unknown` until vocabulary support is present. `bound_to_other_agent` is terminal, not a held route. |
| Secret delivery via `secret_delivery.rs::settle_verified` → `accept_secret_grant` | Same pre-verification keybook/fleet holds. After verify: `awaiting_switch` until Secrets catch-up is complete; `vocabulary_unknown` until the action resolves; `subject_unknown` until subject/entry creation; `answer_pending` until the exact verified container matches the settled card answer. `Carrier::settle_card_answers` feeds answer containers through ordinary delivery and rechecks after the write. A missing preparation, changed subject, or multi-computer secret does not accept via recheck. |
| Agent-policy migration batch via `delivery.rs::accept_migration` → `accept_grant` | Same pre-verification keybook/fleet holds. An exact verified batch can hold `migration_held` with a separate cause: `policy_changed` (frozen policy no longer matches head/coverage), `bot_changed` (frozen bot identity or active incarnation differs), `drift` (rebuild, coverage or vocabulary differs), `paused` (recheck on unpause), or `inventory` (prospective inventory does not equal the frozen expansion). Policy/entry/vocabulary/holder/effect writes and retry re-evaluate these checks, not a special alternate insert. `card_closed`, `payload_bytes`, and `record_bytes` cannot become a valid matching acceptance of the same closed card or mismatched bytes; a changed batch or exact valid container must enter the normal path. A valid batch checks the full prospective inventory and switches before adding consumer narrowings. |

`daemon/main.rs` invokes fleet-change rechecks.
`daemon/callosum_fleet/lifecycle.rs::Carrier::start` rechecks without a KeyBook
before the main loop serves requests. Its task then reads the KeyBook, retrying
until one read has succeeded; `Carrier::run` handles committed writes, retries,
deadlines, and card-answer settlement. Delivered frames also
re-enter the same held-record evaluator. Returning to a prior fleet with still
accepted grants is not a first acceptance and does not change `accepted_at_ms`.

Only two production call sites successfully verify a grant; the first has two
entry paths and the second also has two:

- `core/fleet_record_guard/delivery.rs::settle_held`, from ingress and held-record
  re-evaluation. Its `Ok(verified)` grant branch is before candidate selection:
  use verified **payload rows** even if the eventual answer is a hold (including
  `migration_held`, `vocabulary_unknown`, `awaiting_switch`, etc.), `record_conflict`,
  `window_ended`/`expired`, `not_prepared`, or another refusal after success. The
  verifier's own `Err` is not a successful verification, even if a signature check
  preceded the refusal.
- `core/fleet_record_guard/off_target.rs::settle`, via both `deliver` and
  `off_target::recheck`. Its `(Record::Grant, Some(payload))` success branch can
  bind a marker even when `keep_inert_copy` changes no row. Unverified stage-one
  `wrong_computer` and keybook holds cannot bind it. Verified revokes are not grant
  verification sites. Verify and record the mapping in the same fence as these
  branches; held bytes by themselves do not establish a fleet binding.

Production deletions from `fleet_local_removals` are exhaustive:

| Deleter | Existing effect |
| --- | --- |
| `core/store_fleet_local_revokes.rs::complete_local_revoke`, row-scoped branch | Deletes `(grant_id,row_key)` when byte-matched signed delivery completes the local intent. |
| `core/store_fleet_local_revokes.rs::complete_local_revoke`, whole-grant branch | Deletes all rows of the grant on that completion. |
| `core/store_fleet_local_revokes.rs::prepare_local_revokes` | Drops the narrowing of an old-machine intent that has no newer same-pair rowid; the scan crosses fleets. |
| `core/store_fleet_record_keys.rs::discard_for_recovery` | Clears all local removals in the same transaction as accepted records and queue state. Retained application/first-verification state does not belong to this cleanup. |

`fleet_local_action_removals` does the same for one action of a row, which the Permissions
page's row for starting test runs uses. `complete_local_revoke` deletes an entry when the
signed removal of that action is delivered. `prepare_local_revokes` and
`discard_for_recovery` delete only entries with `durable = 0`: those that no removal event
asked for.

## Production consumption and handler fixtures

In this table **pending** means the exact proposed gated refusal
`{"result":{"error":{"code":"grant_revocations_pending","class":"transient"}}}`
on the local daemon route. Retain all pre-existing errors and checks for requests
that do not need a gated source (including uniform `not_found` / `permanent`,
malformed transport parameters and mode/eligibility refusals). “Fresh card” means
the existing interactive no-saved-allow path; only valid authority from the card
answer can serve that call. Fixtures are anchors for the corresponding gated
handler cases, not a claim that the baseline exercises closed-drain behavior.

| Consumer | Source and consumption boundary | Closed barrier / handler fixture |
| --- | --- | --- |
| `credential.get_scoped` | `daemon/read_surface.rs::get_scoped` checks `read` via `authorize_scoped_as` (exact/category, declared and settings exceptions, reserved or enrolled). A local cached token-key result passes `token_key_read.rs::read_token_key_scoped` and that helper's second authorization; a projected remote ID uses the same local gate before `remote_read`. | Pending. `daemon/incarnation_tests.rs`, `token_key_read_tests.rs`, `tests/support/plugin_reads.rs` and `main.rs::scoped_ops_route_a_remote_id_to_the_remote_read_after_the_grant_check`. Check member, nonmember and absent targets without exposing membership while closed. |
| `credential.get` and `credential.get_many` | `daemon/read_surface.rs::{get,get_many}` resolve independent capability handles; even `token_key_read.rs::read_token_key_handle` rechecks the handle, not a listed grant. There is no saved `read_grants` lookup in this branch and no scoped-ID item. | No saved-grant gate. The batch is `{"results":[...]}` in order; an over-cap request returns exactly `{"results":[{"error":{"code":"too_many_items","class":"context_overflow"}}]}`. `daemon/token_key_read_tests.rs` and `tests/real_daemon_e2e.rs` cover handle batches. If a batch path consumes a gated grant, its refusal is `{"error":{"code":"grant_revocations_pending","class":"transient"}}` in that item at the batch-wide deadline, not at `result.error`. |
| `credential.sign`, `credential.open`, `credential.seal`, `credential.public_key` | `daemon/read_surface.rs` sign and key-address resolution check `sign`, `open`, `seal`, and `read` respectively. The sign and public-key handle forms are independent. Exact `signing:`/`kem:` and `module-runtime` exclusions apply to saved grants, not to category fallbacks. Policy-root and transfer-key fences still apply. | Pending only if a listed saved grant could authorize the requested operation. `daemon/main.rs` scoped/key routing tests, `token_key_read_tests.rs`, and `core/transfer_key_fence_tests.rs`. A synthetic category candidate may be needed for operations whose explicit category grant shape is otherwise refused. |
| `credential.status`, `credential.report_auth_failure`, `usage.report_scoped`, `credential.report_condition`, `credential.clear_condition` | `daemon/read_surface.rs::{status_reply,status,report_auth_failure,report_usage_scoped}` and `consumer_conditions.rs::mutate_condition` check `read` for the scoped ID, including remote dispatch. Overall health and the handle forms have no saved-grant gate. | Scoped pending; no state or report mutation on a gated-only path. `daemon/incarnation_tests.rs`, `usage_report_tests.rs`, and the scoped route/consumer report tests in `main.rs`. |
| `credential.deposit_cookie` | `daemon/read_surface.rs::deposit_cookie` checks `deposit` before writing or recording first use. Current error conversion maps unauthorized coverage to `DepositCookieError::NotFound`; it must not collapse pending into that branch. | Pending. `daemon/main.rs::deposit_cookie_create_replace_route_pins_categories_identity_and_audit` and `core/deposit_cookie_tests.rs`. |
| `account.identity` and `credential.account_token` | `daemon/account_token.rs::{account_identity,account_token}` check separate audience operations before key lookup, mint, cache hit or join of a shared flight. A shared-flight completion cannot rely only on the pre-await grant. | Pending on matching audience only; no mint or cache release. Current `account_token` converts ordinary lack of coverage into `not_found`/`permanent`, which is not the pending reply. `daemon/account_token_tests.rs` covers separate identity and token audiences, cache and enrollment. The confirmed `cortexkit-account:backup-enable` exchange (`daemon/account_token_confirmed.rs::authorize`) applies the same gate before its challenge and again after the person's answer. |
| `credential.list_scoped` and `auth.watch_scoped` | `daemon/read_surface.rs::{list_scoped,watch_scoped_with_expiry}` and `watch_scoped.rs` use the scoped store snapshot for all output, including first-use operation records and watch `keys` digest. | Subset per item **and** operation, including derived metadata, digests and first-use; retain transfer-key exception. An initial snapshot failure stays terminal; after the first notice, retry transient snapshot failure without replacing the last digests or dropping a pending readiness trigger. `daemon/watch_scoped_tests.rs` and `list_scoped_vectors_tests.rs` (open, category changes, revoke). |
| `credential.policy_token` | `daemon/policy_token.rs::serve` → `core/store_policy_token.rs::{prepare,grants_plan,handoff_grants,handoff}`: local exact `policy_token` is the outer grant; in grants mode the live fleet bot action is separate authority, including on cache hit, fresh mint, or prior in-flight mint. A fleet pause, missing action or `grant_not_in_effect` is not a startup refusal. | Pending, without a mode field for this refusal, when either necessary authority is gated. `daemon/policy_token_tests.rs` covers grants-mode action, cached/minted handoff, pause and refusal shape (the existing non-match includes `mode:"grants"` with `grant_not_in_effect`/`permanent`). |
| `credential.installation_repositories`, `credential.installation_token` | Repositories uses the same exact `policy_token` credential grant before GitHub listing and at handoff (`daemon/policy_token.rs::serve_installation_repositories`, `core/store_policy_token.rs::{prepare_installation_repositories,handoff_installation_repositories}`); token checks `installation_token` independently (`core/store_installation_token.rs::{prepare_installation_token,release_installation_token}`). Neither is a consumer of a fleet bot's policy-token action. | Pending if the required stored grant is gated, no listing or mint handoff; an eligible declaration can still suffice. `daemon/installation_repositories_tests.rs` and `github_installations_tests.rs`. |
| Agent/worker `secret.use`, named or by target, local or forwarded | `daemon/secret_use.rs::{serve_on_machine,serve_forwarded}` → legacy `core/store_secret_use.rs` or `core/store_fleet_secret_release.rs` fleet selection. Local fleet mode also considers local once/session rows; the home-side legacy path releases the forwarded response only after its own check. | Local interactive fresh card (`{"result":{"status":"approval_required"}}` where no card is available in that reply); preserve the ordinary sealed interactive route at the home. Otherwise pending on the caller's result surface; the home refusal must survive `daemon/federation/remote_read.rs::map_home_refusal` without falling back to `not_found`. `daemon/secret_use_tests.rs`, `secret_contract_tests.rs`, and `tests/support/access_cingulate.rs`. |
| Local/forwarded sudo and SSH signing | `daemon/secret_use.rs::{parse_local_use,serve_ssh_sign_on_machine,serve_ssh_sign_forwarded}` dispatch to `core/store_secret_use.rs` legacy checks or fleet local-program card/release handlers. Only `aft` enters these routes, with existing local-program and mapped-scope checks; generic `secret.use` does not accept an SSH sign target. | Interactive fresh card, otherwise pending through the same local/forwarded envelope as secret use; never run sudo release or sign on the gated path. `daemon/secret_use_tests.rs::local_ops_check_admission_closed_params_setting_then_scope_and_text`, `secret_contract_tests.rs` routed SSH, and `core/store_fleet_ssh_card_tests.rs`. |
| Named flow `secret.use`, local and forwarded | `daemon/secret_flow.rs::{serve_use,serve_use_forwarded}` → `core/store_secret_flow.rs::secret_flow_use_on_machine` and legacy sealed/home use or the fleet grant lookup when in fleet mode. Request must match installed flow version, code hash, secret incarnation and method. | Automated callers get pending, with forwarding preserving its code/class. `daemon/flow_approval_grant_replies_tests.rs` and `secret_contract_tests.rs` flow and federation cases. |
| Entry-selector flow `secret.use` | `daemon/secret_flow.rs::serve_use` → `core/store_flow_entry_release.rs` matches local and effective fleet candidates. The `EntryRelease::recheck_and_commit` production token path rechecks after the await; its gate must preserve the full candidate count at final handoff, not merely the saved candidate's ID. Forwarded entry-selector flow is expressly refused before any grant lookup by `serve_use_forwarded`. | Exactly one gated candidate: pending, no release/use/audit. Multiple candidates: unchanged `{"result":{"error":{"code":"not_found","class":"permanent"}}}`, even if exactly one candidate is ungated; no candidate is hidden. Forwarded entry-selector flow still returns its existing `not_found` rather than pending. `daemon/secret_contract_tests.rs` and `core/store_flow_entry_approval_tests.rs`; mixed-candidate tests may seed synthetic rows where normal creation would prevent ambiguity. |
| `bot_grants.active` and `bot_grants.watch` | `daemon/manifest.rs::bot_grants_snapshot` and `watch_scoped.rs::open_bot_grants` expose the `core/store_bot_grants_view.rs` projection Plexus uses to route bot calls. Management permission listing is distinct. | In grants mode the usable binding/repository subset comes from surviving ungated pairs, not from gated pairs. Keep `{mode,generation,bindings}` and the `{"mode":...,"generation":...,"kind":"changed","epoch":...,"seq":...}` watch shape. The wire contract requires that a grants-mode generation identifies one bindings view. In policy mode keep NULL generation and bindings. `daemon/manifest_tests.rs`, `watch_scoped_tests.rs`, and `core/fleet_record_guard/inventory_tests.rs`. |

`federation.remote_token` on the paired home authorizes the peer using
`member_grants`, not `read_grants` (`daemon/federation/ingress.rs`); the caller's
scoped route on the requesting vault still consumes its own `read_grants` as
above. `permissions.list`, connector management inventory, the admin CLI's grant
listing, and grant generation/audit lookups are not grant consumption. Declared
grants, settings-only exception paths and independent handles are not rows in the
denominator.

## Delayed-delivery fixture applicability

The columns below refer to authenticated handler deliveries, not direct helper
calls, except for the explicitly labeled direct race. Each `yes` requires an
actual handler fixture for that family. “Other incarnation” includes preserving
an independent grant for a replacement credential/secret, flow version,
or sibling pair. Deliveries compare the stored local clock, never the
informational `granted_at_ms` from the revoke message.

| Family | No row | Stored expired | Other incarnation untouched | Equal, older, newer | Stale informational time | Wrong module | Malformed fleet fields | Reverse deliveries | Direct race | Copy clock skew | Missing device check |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Credential operation | yes | No: no expiry column. | yes | yes | yes | yes | yes | yes | yes | No: no live copy writer. | No: no stored deny. |
| Agent/worker secret | yes | yes | yes | yes | yes | yes | yes | yes | yes | No: sync installs backing secrets, not their grants. | No: no stored deny. |
| Local sudo | yes | yes, including unused once | yes | yes | yes | yes | yes | yes | yes | No: local-only grant, no live copy writer. | No: no stored deny. |
| Local SSH | yes | yes, including unused once | yes | yes | yes | yes | yes | yes | yes | No: local-only grant, no live copy writer. | No: no stored deny. |
| Flow secret | yes | No: flow secret grants have no wall-clock expiry. | yes | yes | yes | yes | yes | yes | yes | No: no live copy writer. | No: no stored deny. |
| Flow entry | yes | No: flow entry grants have no wall-clock expiry. | yes | yes | yes | yes | yes | yes | yes | No: no live copy writer. | No: no stored deny. |
| Fleet bot group | yes | yes; the reviewed request treats the expired record as absent for confirmation but keeps the older pair narrowed | yes | yes, including primary changes | yes | yes | yes, including ID/pair mismatch | yes | yes, distinct local/reviewed intents | yes, signed issued time versus local acceptance time; an inert copy never counts as a record. | No: no stored deny. |
| Fleet secret | yes | yes; the reviewed request treats the expired record as absent for confirmation but keeps the older pair narrowed | yes | yes, including primary changes | yes | yes | yes, including ID/pair mismatch | yes | yes, distinct local/reviewed intents | yes, signed issued time versus local acceptance time; an inert copy never counts as a record. | No: no stored deny. |

Additional cross-family fixtures distinguish a structurally excluded credential
ID (never listed, or since moved into `module-runtime`) from an expired but still
stored row. Retained grants under an enrollment name and no-op default seeding do
not acquire a second timestamp or provenance. For each installer above, exercise
one pause before the fence/sample and another after the sample, then test the
equal time separately; for each live-copy writer, add the inverse clock-skew
orders and the both-newer case. Fleet fixtures additionally cover hidden and
paused effective pairs, partial cancel, held-only absence, exact first verified
binding, prior-machine and prior-fleet records, proof and recovery, without
treating inert copies as removable permissions.

## Storage contract for the revocation slices

- `grant_revoke_applications` is keyed by `(account, revoke_id)`; a row without an
  outcome is a request reservation. `target_module`, `target_grant_id`,
  `requested_at_ms`, `reported_granted_at_ms`, `reviewed_fleet_id`,
  `reviewed_grant_id` and `reviewed_row_key` hold the immutable request fields.
  `reported_granted_at_ms` is the event's informational `granted_at_ms`, compared
  for request identity only, never for grant removal. A NULL reviewed pair means local scope.
  NULL `reviewed_fleet_id` on a reviewed request means the request did not identify
  a fleet; it is not populated by later binding. Store the check on that
  application independently so a checked replay can advance an unchecked one.
- `bound_fleet_id` records the application fleet, distinct from the authenticated
  request's optional fleet and `suppression_fleet_id`. An active `suppression`
  with NULL `suppression_fleet_id` is an unbound marker. The reviewed pair and
  marker index are independent of delivery account. `first_verified_fleet` holds
  one mapping per `(grant_id,row_key)` in the store, seeded in order from inert
  copies then accepted grants. Neither a read of held bytes nor a new account is
  authority to bind or replace it.
- `intent_record_id`, `intent_fleet_id`, and `intent_issued_at_ms` preserve the
  original intent reference (including a reused intent); there is no foreign
  key to the queue's deletable intent. `computers` preserves the reviewed scope,
  including unsupported targets. `outcome` and `applied_at_ms` belong to the first
  application commit. `fleet_error` records a terminal confirmation cause;
  `recovery_finalized` records whether recovery rather than ordinary finalization
  committed the terminal evidence. A confirmation's exact bytes determine its
  serialized disposition, even after the intent has been cleared.
- `grant_revoke_confirmations` holds immutable bytes and a unique `publish_id`
  keyed by `(account,revoke_id,generation)`. The latest committed generation is
  replayed for the original account only; receipts from earlier generations do
  not authorize acknowledging the current one. `grant_revoke_narrowed_pairs`
  records each `(fleet_id,grant_id,row_key)` under its application and has a
  separate lookup index by that triple so cleanup matches the accepting fleet,
  not the account or the currently named fleet. Neither child cascades on intent
  deletion. Recovery does not prune applications, confirmations, narrowings or
  the first-verification mapping.
- `fleet_local_revoke_intents.kind` distinguishes `local` and `reviewed`;
  `computers` stores the listed machine IDs in order (NULL is unbound local).
  `accepted_record_digest` is the record digest at successful queue admission;
  `refusal_cause` records the first definitive `signer_refused`,
  `machine_changed`, or `fleet_changed`. The old intent bytes and rowids are not
  regenerated by migration. In particular, refused-before-build has no record,
  digest or scope. The open pair indexes separate local and reviewed kinds, and
  the whole-grant index includes kind.
