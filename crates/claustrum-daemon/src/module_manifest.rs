//! What the vault declares to the CortexKit service: its operations, capabilities and stores.

use super::*;

/// Manifest for vault reads, authenticated operator operations and vault-owned schema.
/// The daemon's `subc.jsonc` sets `reserved: true`; HELLO echoes the launch nonce.
pub(super) fn manifest(
    module_id: &str,
    launch_nonce_source: Option<LaunchNonceSource>,
) -> ModuleManifest {
    // BUILT THROUGH THE BUILDER, NOT A STRUCT LITERAL, because subc-protocol 0.16.0
    // made `ModuleManifest` `#[non_exhaustive]`. That migration was compile-loud -- a
    // literal simply stops compiling -- and the point of it is that FUTURE field
    // additions upstream will not break this module at all.
    //
    // THE HAZARD THE BUILDER INTRODUCES, WHICH THE COMPILER CANNOT CATCH: every optional
    // field defaults to `None`, so a setter dropped in a later edit is a SILENT semantic
    // change rather than a build failure. `self_signals` is the one that matters --
    // `Some(vec![..])` and `None` are different CLAIMS (see below), and dropping the call
    // would quietly retract the stronger one while everything still compiled and passed.
    // Pinned by `the_self_signal_declaration_matches_what_the_refresher_actually_does`,
    // which `expect`s Some with the reason attached.
    //
    // So EVERY optional field is set EXPLICITLY below, including the one whose value
    // equals the builder's default. A deliberate absence expressed by omission reads as
    // an absence nobody considered, and it takes its explaining comment with it when it
    // goes.
    //
    // `protocol_ver` is the deliberate exception: the builder bakes in the
    // `PROTOCOL_VERSION` of the crate compiled into this binary, which is strictly better
    // than restating it here, because a restatement is a second place that can disagree
    // with the wire it names.
    let mut builder = ModuleManifest::builder(
        module_id.to_string(),
        program_version().to_string(),
    )
    // Support declaration, not authority: only the inherited stream selects the path.
    .registration_channel(true)
    // TRUST TIER AND BINDINGS MOVED OUT OF `builder()` IN PROTOCOL 0.19 and are set here
    // explicitly for the same reason every other optional setter below is: the builder
    // defaults both to None, and an absence expressed by omission is indistinguishable
    // from a field nobody considered.
    //
    // 0.19's own note says the daemon evaluates neither on any production path, and that
    // a required-but-unread field forces producers to invent fabricated values. Both are
    // true and neither makes these values fabricated HERE: this module really is
    // first-party, and it really does own a project-scoped SQLite schema. Keeping them
    // declared costs two calls and keeps the manifest a description of the module rather
    // than of what the supervisor currently bothers to read -- which is a fact about the
    // reader, and readers change.
    .trust_tier(Some(TrustTier::FirstParty))
    // The vault runs only its own code. With false, any provider_declarations it
    // requests in HELLO become effective without operator approval. It requests
    // none today; adding provider declarations requires the owner's approval first.
    .hosts_third_party_code(false)
    // The person-facing name the apps' Permissions pages show for this module's grants.
    // The builder refuses text that isn't plain or is over 40 characters; this literal
    // passes, and every test that builds the manifest would panic here if it ever didn't.
    .display_name(Some("Credential Vault".into()))
    .expect("the vault's display name is a valid literal")
    // The project name the desktop app's Settings page shows over the module id.
    // Without it the app can only capitalise the module id. Validated like
    // `display_name`; this literal passes, and every test that builds the
    // manifest would panic here if it ever didn't.
    .module_name(Some("Claustrum".into()))
    .expect("the vault's project name is a valid literal")
    // The Lucide icon the apps show beside the module in Settings and the catalog.
    .icon("key-round")
    .expect("the vault's icon is a valid Lucide name")
    .bindings(Some(Bindings {
        storage: StorageBinding {
            kind: StorageKind::Sqlite,
            scope: StorageScope::Project,
            owns_schema: true,
        },
        vault_grants: Vec::new(),
        identity: IdentityBinding {
            requires: Vec::new(),
            optional: Vec::new(),
        },
    }))
    // Cingulate discovers grant inventories by capability rather than module name.
    // Protocol 0.33.2 stamps flow_version, flow_code_hash and flow_install_id only
    // for readers providing flow-identity-scopes/v1. This vault reads those fields
    // from sender params; it still refuses flow-scoped transport route binds.
    // The vault never reads project fields from route.bind, so the supervisor can
    // omit its legacy project-root compatibility field on binds to this target.
    // The daemon sends route.bind's `caller` record only to targets declaring
    // caller-attestation/v1. Without it every bind arrives with no attestation, so
    // declared grants and module secrets, which both require one, admit nobody.
    .capabilities(Some(subc_protocol::manifest::CapabilityDeclarations {
        provides: vec![
            "permissions/v1".to_owned(),
            "grant-revoke/v1".to_owned(),
            "grant-revoke-fleet/v1".to_owned(),
            subc_protocol::peer::OPERATOR_APP_CAPABILITY.to_owned(),
            subc_protocol::peer::PEER_BUILD_CAPABILITY.to_owned(),
            subc_protocol::scope::FLOW_IDENTITY_SCOPES_CAPABILITY.to_owned(),
            subc_protocol::scope::BIND_NO_PROJECT_CAPABILITY.to_owned(),
            subc_protocol::peer::CALLER_ATTESTATION_CAPABILITY.to_owned(),
            "secret-use-query/v1".to_owned(),
            "secret-use-credential/v1".to_owned(),
            secret_use::SUDO_START_CAPABILITY.to_owned(),
            credentials_core::sync_seal::PROGRAM_INPUT_CAPABILITY.to_owned(),
            "token-key-local-create/v1".to_owned(),
            key_take_back::CAPABILITY.to_owned(),
            "connect-ref-bound/v1".to_owned(),
            "login-move/v1".to_owned(),
            "approval-key-rsa/v1".to_owned(),
            "account-approve-check/v1".to_owned(),
            "policy-token-action/v1".to_owned(),
            "policy-token-mode/v1".to_owned(),
            "installation-repositories/v1".to_owned(),
            copilot_usage::CAPABILITY.to_owned(),
            own_record_state::CAPABILITY.to_owned(),
            fleet_ops::CAPABILITY.to_owned(),
            // `manifest.propose_bindings` takes lists of up to 1,000 repositories.
            "bot-binding-proposals-1000/v1".to_owned(),
            "bot-group-proposals/v1".to_owned(),
            // Accepts `client_features` on `secret.request_flow_approval`.
            "flow-install-grants/v1".to_owned(),
            "secret-flow-install-status/v1".to_owned(),
            callosum_fleet::CAPABILITY.to_owned(),
            callosum_fleet::DENY_CAPABILITY.to_owned(),
            approver_key::LIFT_CAPABILITY.to_owned(),
            approver_key::TAP_CAPABILITY.to_owned(),
            approver_key::TRANSFER_ALLOW_CAPABILITY.to_owned(),
            transfer_local::CAPABILITY.to_owned(),
            recovery_lock_route::CAPABILITY.to_owned(),
            "doctor/v1".to_owned(),
            "backup-enable-token/v1".to_owned(),
            // Accepts `asked_over` in the request for the token that turns on the backup.
            "backup-enable-asked-over/v1".to_owned(),
            // Connected Devices also delivers the vault's grants and revokes that name only
            // other computers. The vault keeps them as copies for the Secrets page.
            "fleet-guard-others/v1".to_owned(),
            callosum_fleet::SHOWN_CAPABILITY.to_owned(),
            #[cfg(feature = "record-hold")]
            "record-hold/v1".to_owned(),
            // Accepts one device signature over a list of digests, in fleet record
            // containers and on `secret.approve`.
            "signature-list/v1".to_owned(),
            // Secret rules may name a port or an IP address.
            credentials_core::agent_secret::PORT_RULE_CAPABILITY.to_owned(),
            push_keys::CAPABILITY.to_owned(),
            bus_hub_tls::CAPABILITY.to_owned(),
            manage_phone::THIS_COMPUTER_ONLY_CAPABILITY.to_owned(),
            manage_phone::DESKTOP_CAPABILITY.to_owned(),
            secret_use::WORKERS_CHOICE_CAPABILITY.to_owned(),
            secret_use::EXPECTS_EMPTY_CAPABILITY.to_owned(),
            cortexkit_role_agent_data::PROVIDES.to_owned(),
            "secret-delete-elsewhere/v1".to_owned(),
            secret_copies::CAPABILITY.to_owned(),
            secret_watch::CAPABILITY.to_owned(),
            credentials_core::sync_seal::SECRET_EDIT_CAPABILITY.to_owned(),
            module_secret::SET_ASIDE_CAPABILITY.to_owned(),
        ],
        requires: Vec::new(),
        must_never_reach: Vec::new(),
    }))
    // Keep the vault switch's stable id so existing approvals remain on the same switch.
    .role_declarations(BTreeMap::from([(
        "peer-sharing/v1".to_owned(),
        serde_json::Map::from_iter([("shares".to_owned(), json!([{
            "id": "vault",
            "label": "Use sign-ins and secrets saved here",
            "operations": federation::ingress::FEDERATION_OPS,
            "peer_classes": ["computer"],
        }]))]),
    ), (
        callosum_fleet::ROLE.to_owned(),
        serde_json::Map::from_iter([("kinds".to_owned(), json!(["fleet-revoke/v1", "fleet-grant/v1"]))]),
    )]))
    .operation_delivery(BTreeMap::from([
        ("connectors.watch".to_owned(), OperationDelivery::WATCH),
        (secret_watch::OP.to_owned(), OperationDelivery::WATCH),
        (manifest::OP_BOT_GRANTS_WATCH.to_owned(), OperationDelivery::WATCH),
    ]))
    // `provenance` carries the ONE fact this build actually knows about itself.
    //
    // The protocol's four fields are build_git_sha, build_lock_digest, wire_crate_version
    // and store_schema_version, each optional, validated for shape only (non-empty, <=128
    // bytes, printable ASCII). So the constraint on filling them is honesty rather than
    // syntax, and a value invented to look complete is worse than an absent one: a
    // supervisor comparing provenance across a fleet treats a present field as a claim.
    //
    // WHAT IS DECLARED:
    //   build_git_sha        from the same `BUILD_REV` that `--version` reports.
    //                        `scripts/release-build.sh` stamps CK_BUILD_REV from a clean
    //                        tree; an unstamped development build reports "unknown", and
    //                        the block is omitted rather than publish a placeholder
    //                        wearing the shape of a sha.
    //   wire_crate_version   filled BY `build_provenance()` from the subc-protocol linked
    //                        into this binary. This module no longer names it at all --
    //                        the constant is not even imported here any more, which is the
    //                        mechanical evidence that the hand-copied path is gone rather
    //                        than merely discouraged. Distinct from `module_version` above,
    //                        which is this module's own version and says nothing about the
    //                        wire it speaks.
    //
    // WHAT IS NOT, and why it is absent rather than forgotten:
    //   build_lock_digest    nothing hashes Cargo.lock at build time today. Adding it is
    //                        a release-script change, not a manifest one.
    //
    // store_schema_version is DERIVED, never typed. `newest_migration_version()` reads the
    // migration list, so this declaration cannot drift from the schema it describes -- and
    // drift was the live hazard, not a hypothetical: the issue asking for the accessor
    // cited 6, this comment used to say 6, and the list already held 7. Both were true
    // when written.
    //
    // DO NOT fill it from `RECORD_SCHEMA_VERSION`. That constant is public, is a
    // compile-time integer, and names the encrypted record BODY schema -- a different
    // domain that reads 1. It would be a WELL-FORMED value from the WRONG DOMAIN, which
    // every check on this path (non-empty, <=128 bytes, printable ASCII) accepts, and
    // which is worse than absence because a present field stops the reader asking.
    // BUILT THROUGH `build_provenance()` RATHER THAN AS A STRUCT LITERAL, and the reason
    // is not the form validation it adds. The constructor takes three arguments and fills
    // `wire_crate_version` ITSELF from the linked crate -- so the one field whose entire
    // content is a referent to "the subc-protocol compiled into this binary" can no longer
    // be passed by hand. The literal above passed it correctly, and passing it at all is
    // the hand-copied-string failure mode the field's own doc warns about. Deleting the
    // ability to get it wrong beats getting it right.
    //
    // ON `Err` THE WHOLE BLOCK IS OMITTED. A nonconforming fact is not repaired into a
    // conforming one, and a partially-populated provenance would be a claim the census
    // cannot distinguish from a complete one.
    //
    // The `!= "unknown"` guard is REDUNDANT -- `normalize_provenance_fact` filters
    // "unknown", "unavailable" and "none" to omission before any form check. It stays
    // because a reader of THIS file should see the omission decision where they are
    // looking, without having to know a sentinel list that lives in another crate. Braces,
    // documented as braces.
    .provenance({
        let rev = credentials_core::contract::BUILD_REV;
        let built = (rev != "unknown")
            .then(|| {
                build_provenance(
                    Some(rev),
                    None,
                    Some(&credentials_core::store::newest_migration_version().to_string()),
                )
                .ok()
            })
            .flatten();
        // The nonce source is a fact about this LAUNCH, not about the build, so it is
        // declared even on a dev build that has no revision to state. The supervisor
        // reads it to decide when the environment copy of the nonce can be withdrawn.
        match (built, launch_nonce_source) {
            (built, None) => built,
            (Some(p), source) => Some(p.with_launch_nonce_source(source)),
            (None, source) => Some(ManifestProvenance::new().with_launch_nonce_source(source)),
        }
    })
    // ONE periodic behaviour exists in this daemon, and the list is exhaustive by
    // inspection rather than recollection: every `interval`/`sleep` outside `#[cfg(test)]`
    // was enumerated, and the only non-test tick is the health refresher. The
    // per-connection spawn is event-driven, not periodic.
    //
    // `Some(vec![..])` NOT `None`, and the difference is the whole value: an exhaustive
    // list also states what is ABSENT. This module generates NO periodic traffic against
    // any provider -- refresh is strictly demand-driven, dispatched by a caller's
    // `credential.get` and never by a timer of mine. An analyst seeing rhythmic token
    // traffic attributed to this vault is looking at a consumer's poll; `None` would leave
    // that question open.
    .self_signals(Some(vec![SelfSignalDeclaration {
        name: "health_snapshot_refresh".to_string(),
        kind: SelfSignalKind::Poller,
        // Observe is load-bearing here: this task runs a no-decrypt metadata scan, an
        // open-intent count and the audit-tip read. It writes nothing.
        effect: SelfSignalEffect::Observe,
        anchored_to: SignalAnchor::FixedInterval,
        // DERIVED from the constant the ticker actually uses, so the declaration cannot
        // drift from the cadence in force.
        cadence: Some(SignalCadence::Literal {
            interval_ms: HEALTH_REFRESH_INTERVAL.as_millis() as u64,
        }),
        domain: Some("vault-store".to_string()),
        // The composition is what an operator gets wrong: worst-case staleness of a served
        // snapshot is THIS interval plus the supervisor's probe cadence, not either alone.
        note: Some(
            "recomputes the cached health snapshot off the probe path, so a \
             HealthCheck reply touches no database"
                .to_string(),
        ),
    }]))
    .provides(vec![ProviderRole::ManagementSurface {
        // ModuleManaged, and this is a claim about observed behaviour rather than the
        // value that compiles. All three would.
        //
        // NOT Serial: one in-flight call at a time would be a lie and an expensive one. A
        // `get` that triggers an OAuth refresh blocks on a provider's token endpoint for
        // hundreds of milliseconds, and every other consumer's read of an unrelated
        // credential would queue behind it.
        //
        // NOT StatelessParallel: this surface has ordering-sensitive state.
        // Credential-scoped admin mutations serialize under
        // RefreshEngine::with_admin_lock so they cannot interleave with a refresh of the
        // same credential, and concurrent gets on one credential are coalesced by the
        // engine's per-credential single-flight lock rather than each firing its own token
        // exchange.
        //
        // ModuleManaged says exactly what is true: calls may arrive concurrently across
        // channels, and THIS MODULE decides what may overlap -- which it does per
        // credential id, not per connection.
        //
        // BOTH HALVES OF THE CLAIM REST ON TESTS RATHER THAN ON THIS COMMENT, in
        // credentials-core/src/engine_tests.rs:
        //
        //   `concurrent_gets_single_flight_one_upstream_call` -- the module schedules
        //   internally: concurrent gets on ONE credential produce exactly ONE upstream
        //   token exchange. Delete the coalescing and each caller fires its own refresh,
        //   so the module schedules nothing.
        //
        //   `refreshes_on_different_credentials_overlap_rather_than_serialising` -- calls
        //   may overlap ACROSS credentials. Key the single-flight map globally instead of
        //   per credential and this surface is secretly Serial; the first test still
        //   passes, because it never touches a second credential.
        //
        // The second test was missing until 2026-08-16, so half of this declaration was
        // decoration. Both are proofs by construction: one counts upstream calls, the
        // other blocks each refresh on a two-party barrier so a serialising engine HANGS
        // rather than passing slowly.
        //
        // DECLARING IT EXPLICITLY CHANGES NOTHING ON THE WIRE TODAY, and that is worth
        // knowing before someone treats a protocol bump as deploy pressure.
        // `ManagementSurface.concurrency` carries `#[serde(default)]` upstream and
        // `Default for Concurrency` is `ModuleManaged`, so a daemon built before the field
        // existed registers with the same value this line states. Checked at source
        // 2026-08-16 against subc-protocol 0.12 (ToolProvider has NO default -- new roles
        // must declare it; only the pre-existing shape is defaulted).
        //
        // So an older deployed vault is safe across a supervisor upgrade: it neither fails
        // to register nor gets a different concurrency contract. The value of saying it
        // out loud is that the manifest stops depending on an upstream default staying
        // what it is.
        concurrency: Concurrency::ModuleManaged,
        operations: transfer_peer::with_operations(manage_phone::with_operations(vec![
            ManagementOperation { name: "secret.phone_keys_register".into(), description: Some("Register the public keys a phone uses to protect secrets.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.deposit_keys".into(), description: Some("Show the public keys used to protect a deposited secret.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.deposit".into(), description: Some("Save a secret typed on this device in the vault.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "key.deposit".into(), description: Some("Save a sealed service key from a registered phone.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "connect.describe".into(), description: Some("Show catalog fields and whether each service is connected.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.approve".into(), description: Some("Allow a Fonso or automation to use a saved secret.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.approve_batch".into(), description: Some("Approve several vault permissions with one desktop confirmation.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "access.approve".into(), description: Some("Allow a plugin to use the requested sign-in or key.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.passkey_seal_phone".into(), description: Some("Make a passkey recovery file after approval on the phone or a Desktop.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.list".into(), description: Some("List saved secrets and their approval status.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: secret_watch::OP.into(), description: Some("Follow changes to saved secrets and their approval status.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: secret_copies::CHECK_OP.into(), description: Some("Check what a paired computer reported having.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: secret_copies::COPIES_OP.into(), description: Some("List keys and passwords to change after removal.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.delete".into(), description: Some("Delete a saved secret after approval.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.revoke_grant".into(), description: Some("Revoke a Fonso's permission to use a saved secret.".into()), kind: ManagementOperationKind::Mutate },
            // Which vault holds this account's secrets, so a phone finds the home from a field it reads.
            ManagementOperation { name: "secret.home".into(), description: Some("Show which computer holds this account's Fonso secrets.".into()), kind: ManagementOperationKind::Query },
            // A use can consume a grant with duration `once`, so it must not be relayed as a retryable query.
            ManagementOperation { name: "secret.use".into(), description: Some("Release a saved secret for use by an approved Fonso.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.cancel".into(), description: Some("Cancel a program input request.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.targets".into(), description: Some("Name the services on other ports that some saved keys belong to.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.ssh_sign".into(), description: Some("Sign a Fonso's SSH request with a saved key that never leaves the vault.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "manifest.propose_bindings".into(), description: Some("Keep one approval card for each Fonso's bot, with every repository it needs.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "manifest.propose_groups".into(), description: Some("Keep one approval card for the new permissions that Fonsos' bots lack.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "bot_grants.active".into(), description: Some("Show the GitHub repository grants for Fonsos' bots.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "bot_grants.watch".into(), description: Some("Follow changes to the GitHub repository grants for Fonsos' bots.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "credential.policy_token".into(), description: Some("Create a short-lived GitHub token limited to the approved repositories and permissions.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "credential.installation_repositories".into(), description: Some("List the repositories a GitHub App installation can access without returning a token.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "github_app.present".into(), description: Some("Check whether this vault holds a GitHub App for a Fonso.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "credential.installation_token".into(), description: Some("Create a short-lived token that clones one GitHub repository.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.request_flow_approval".into(), description: Some("Ask a person to approve an automation's use of a saved secret.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.revoke_flow_grants".into(), description: Some("Revoke an automation's permission to use saved secrets.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.flow_install_status".into(), description: Some("Check which secret approvals an automation has received on this vault.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "permissions.list".into(), description: Some("List which modules and plugins may use each sign-in, key or secret.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "connectors.list".into(), description: Some("Show the saved sign-ins and keys available on this device.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "github.installations".into(), description: Some("List the GitHub App installations connected to this account.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "github.installation_repositories".into(), description: Some("List repositories available from a connected GitHub App installation.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "enrollment.list".into(), description: Some("List the plugins connected to this vault and when each last used it.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "login.providers".into(), description: Some("Show the providers available for signing in.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "gateway.create".into(), description: Some("Save a key for a company AI gateway on this device.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "apikey.create".into(), description: Some("Save a named API key on this device.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "key.create".into(), description: Some("Save or replace a service key with named fields.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: key_take_back::OP.into(), description: Some("Remove a chat bot key you just saved.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "connectors.watch".into(), description: Some("Follow changes to saved sign-ins and keys as they happen.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "permissions.revoke".into(), description: Some("Stop a module or plugin from using a sign-in, key or secret.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation {
                name: OP_ACCOUNT_TOKEN.to_string(),
                description: Some("Get a short-lived CortexKit account token signed with this computer's key.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_ACCOUNT_IDENTITY.to_string(),
                description: Some("Read the CortexKit account this computer is signed into.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_ADMIN_CHALLENGE.to_string(),
                description: Some("Start a vault change made by the person at this computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_ADMIN_OP.to_string(),
                description: Some("Apply a vault change made by the person at this computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_OPERATOR_OP.to_string(),
                description: Some("Remove, re-enable, set a plan for or revoke access to a sign-in or key from the desktop app.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation { name: "operator.request".into(), description: Some("Send an approval card for a plugin or for added access.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "operator.request_status".into(), description: Some("Check whether a plugin approval card has been answered.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "approver.key_status".into(), description: Some("Show whether this vault keeps this computer's approval key.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "approver.key_create".into(), description: Some("Make an approval key for a computer that has no other safe place for one.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "approver.sign".into(), description: Some("Sign one approval after the person at this computer has confirmed it.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "approver.transfer_allow".into(), description: Some("Allow a recovery key transfer after the person at this computer has confirmed it.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "approver.key_delete".into(), description: Some("Delete the approval key this vault keeps for this computer.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "approver.tap_key_status".into(), description: Some("Show whether this computer has a key for everyday permissions.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "approver.tap_key_create".into(), description: Some("Make this computer's key for everyday permissions, which need only a press.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "approver.tap_sign".into(), description: Some("Sign one everyday permission after the person's press in Alfonso.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "approver.tap_key_delete".into(), description: Some("Delete this computer's key for everyday permissions.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation {
                name: OP_DEPOSIT_COOKIE.to_string(),
                description: Some("Save an approved browser session in this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            // Written as literals, like the catalog entries above: the federation test
            // stand-in reads this list from source text. A misspelling fails the
            // connectors classification test, which matches names with `module_secret::is_op`.
            ManagementOperation { name: "module_secret.put".into(), description: Some("Save or replace a secret belonging to a CortexKit module.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "module_secret.get".into(), description: Some("Return a saved secret to a CortexKit module that owns it.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "module_secret.delete".into(), description: Some("Delete a secret belonging to a CortexKit module.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "module_secret.list".into(), description: Some("List the secrets belonging to a CortexKit module.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: module_secret::SET_ASIDE.into(), description: Some("Set aside this computer's Connected Devices identity after operator confirmation.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "push.secrets_read".into(), description: Some("Give a paired phone the secrets that protect its alerts from this computer.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "push.sender_keys_read".into(), description: Some("List the public keys this computer seals phone alerts with.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "push.sender_key_next".into(), description: Some("Make the next key for phone alerts, or return the one already made.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "push.sender_key_retire".into(), description: Some("Remove an old key for phone alerts and revoke every permission to use it.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.derived_key".into(), description: Some("Return the key Engram uses to protect its recovery copy.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: recovery_lock_route::SYNC.into(), description: Some("Keep this vault's backup recoverable with the account's recovery key.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: recovery_lock_route::CONFIRM.into(), description: Some("Let the account's recovery key open this computer's backup after you confirm.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.restore_key".into(), description: Some("Return the entered key to Backup and Restore for one use.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "recovery.restore_key_enter".into(), description: Some("Check entered recovery words for the signed-in account.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.restore_key_skip".into(), description: Some("Continue a restore without the sign-ins and keys that need an earlier recovery key.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.restore_step".into(), description: Some("Check or carry out one step of a confirmed restore.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.passkey_prepare".into(), description: Some("Prepare a passkey recovery file.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.passkey_seal".into(), description: Some("Make a recovery file that your passkey opens.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.key_create_prepare".into(), description: Some("Prepare a new recovery key and show its words.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.key_create_confirm".into(), description: Some("Keep a prepared recovery key in this vault.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.password_file_create".into(), description: Some("Make a password-protected recovery file.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.key_import".into(), description: Some("Use a recovery key from your other computers on this vault.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.status".into(), description: Some("Show whether this vault and its fleet keep a recovery key.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: transfer_local::STATUS.into(), description: Some("Show recovery key offers and transfers for this vault.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: transfer_local::CANCEL.into(), description: Some("Stop a recovery key transfer before it commits.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: transfer_local::START.into(), description: Some("Ask to receive a recovery key from a paired computer.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "sync.resolve".into(), description: Some("Keep one copy of a synced key.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.key_change_discard".into(), description: Some("Discard an unfinished recovery key change without creating a key.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation {
                name: OP_ENROLL_PROPOSE.to_string(),
                description: Some("Start a plugin's request to use this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_ENROLL_POLL.to_string(),
                description: Some("Check whether a plugin's request to use this vault was approved.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_ENROLL_ROTATE.to_string(),
                description: Some("Replace the key a plugin uses to reach this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_GET.to_string(),
                description: Some("Return a saved sign-in or key to the holder of its access handle, never a private signing key.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_seal".into(),
                description: Some("Encrypt data so only your computers can open it.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_open".into(),
                description: Some("Open data protected for your computers and available to this device.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_seal_batch".into(),
                description: Some("Encrypt multiple items for your computers in their original order.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_open_batch".into(),
                description: Some("Open multiple items protected for your computers and return a result for each one.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_status".into(),
                description: Some("Show your computers' current key state and any pending replacement.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_mint".into(),
                description: Some("Prepare a replacement key for your computers without changing the current one.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_commit".into(),
                description: Some("Make a prepared key current for your computers.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_discard".into(),
                description: Some("Discard a prepared key for your computers without changing the current one.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_import".into(),
                description: Some("Import a verified key for your computers from a paired computer.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_wrap_for".into(),
                description: Some("Let a paired computer open data protected by your computers' keys.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.name_current".into(),
                description: Some("Give your current computer group a recognizable name.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.list".into(),
                description: Some("List your current computer group and other computer groups available to this device.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: callosum_fleet::RECORD_SIGN.into(),
                description: Some("Sign a fleet record result with this computer's key.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: callosum_fleet::DELIVER.into(),
                description: Some("Deliver a signed fleet record to the vault guard.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: callosum_fleet::SHOWN.into(),
                description: Some("Offer a permission a paired computer reports applying.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: callosum_fleet::HELD.into(),
                description: Some("List signed fleet record containers held by the vault guard.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: callosum_fleet::CAUGHT_UP.into(),
                description: Some("Acknowledge earlier fleet record deliveries.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.adopt".into(),
                description: Some("Make one saved group of your computers current on this device.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.begin".into(),
                description: Some("Save the current group of your computers and start a new one on this device.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.drop".into(),
                description: Some("Remove a saved group of your computers that is not current on this device.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_GET_SCOPED.to_string(),
                description: Some("Return one allowed sign-in or key to a module or plugin, excluding private signing keys.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: own_record_state::OP.to_string(),
                description: Some("Check whether a key named by this module is present and readable, without returning it.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: copilot_usage::OP.to_string(),
                description: Some("Read GitHub Copilot usage limits without returning the sign-in.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_USAGE_REPORT_SCOPED.to_string(),
                description: Some("Send a provider usage reading for a sign-in this caller may use.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_LIST_SCOPED.to_string(),
                description: Some("List the sign-ins and keys a module or plugin is allowed to see, without returning their secret values.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_WATCH_SCOPED.to_string(),
                description: Some("Follow changes to the sign-ins and keys a module or plugin is allowed to use.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_GET_MANY.to_string(),
                description: Some("Return a limited set of saved sign-ins and keys to a module or plugin, excluding private signing keys.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_STATUS.to_string(),
                description: Some("Show whether a sign-in or key is ready without returning its secret value.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            // Query rather than Mutation: signing reads a stored key and returns a derived
            // value, changing NO vault state -- no version bump, no audit mutation,
            // nothing to reconcile after a crash. The authority it exercises is real, but
            // authority and mutation are different axes and the manifest kind describes
            // the second.
            ManagementOperation {
                name: OP_SIGN.to_string(),
                description: Some("Sign supplied data with a saved key while keeping the private key in this vault.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            // Query rather than Mutation for the same reason as `credential.sign`: this
            // derives public bytes from a stored key without writing a record or appending
            // to the audit chain, so callers may publish on demand.
            ManagementOperation {
                name: OP_PUBLIC_KEY.to_string(),
                description: Some("Return the public half of a saved signing key without exposing the private key.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_BUS_HUB_TLS_ROTATE.to_string(),
                description: Some("Replace the Message Bus hub's TLS identity after a hub move.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_OPEN.to_string(),
                description: Some("Open protected data with a saved key available to a module or plugin.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            // Query, as `credential.sign` with per-signature audit is: the one durable
            // write is an audit-chain row recording that the key was used. No record,
            // version or grant changes, and a repeated call just records a second use.
            ManagementOperation {
                name: OP_SEAL.to_string(),
                description: Some("Protect data for a chosen recipient with a saved key available to a module or plugin.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_REPORT_AUTH_FAILURE.to_string(),
                description: Some("Record that a provider rejected a sign-in token issued by this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_REPORT_CONDITION.to_string(),
                description: Some("Record a provider problem affecting a saved sign-in.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_CLEAR_CONDITION.to_string(),
                description: Some("Clear a saved sign-in's provider problem after it recovers.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            // The ops another computer's vault calls on this one, relayed by callosum.
            // Callosum only offers a paired computer what this catalog declares, so
            // leaving them out made federation unreachable however the profile was set.
            // Declaring them grants nothing: dispatch answers them only on a mapped member
            // channel, and only with that member's own grants.
            ManagementOperation {
                name: federation::ingress::OP_REMOTE_TOKEN.to_string(),
                description: Some("Give a paired computer a short-lived sign-in token without sharing the refresh secret.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_REPORT_AUTH_FAILURE.to_string(),
                description: Some("Record that a provider rejected a token shared with a paired computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_REPORT_CONDITION.to_string(),
                description: Some("Record a provider problem reported by a paired computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_CLEAR_CONDITION.to_string(),
                description: Some("Clear a provider problem after a paired computer reports recovery.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_TRANSFER_DELIVER.to_string(),
                description: Some("Receive a protected key from a paired computer for later approval.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            // A query: the reply is either sealed to the asking vault or holds no
            // material, so callosum keeping no reply body is right. A query may still
            // write home state, as `federation.remote_token` commits its issue audit.
            ManagementOperation {
                name: federation::ingress::OP_SECRET_USE.to_string(),
                description: Some("Release a saved secret securely to an approved paired computer.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_SECRET_TARGETS.to_string(),
                description: Some("Name the services on other ports for a paired computer.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_SECRET_SSH_SIGN.to_string(),
                description: Some("Use a saved SSH key for an approved login from a paired computer.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL.to_string(),
                description: Some("Record a paired computer's request for approval to use a saved secret.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS.to_string(),
                description: Some("Revoke a paired computer task's permission to use saved secrets.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            // A query that writes nothing: it reports which of this computer's permissions
            // serve, for records a paired computer already holds copies of.
            ManagementOperation {
                name: federation::ingress::OP_SECRET_GRANT_STATES.to_string(),
                description: Some("Tell a paired computer which of its copied permissions serve on this computer.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            // A query that writes nothing. The two below change who holds the login.
            ManagementOperation {
                name: federation::ingress::OP_LOGIN_MOVE_READY.to_string(),
                description: Some("Tell a paired computer whether this one could take over a sign-in.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_LOGIN_MOVE_TAKE.to_string(),
                description: Some("Take a sign-in from a paired computer and hold it here from now on.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_LOGIN_MOVE_CANCEL.to_string(),
                description: Some("Stop a paired computer's sign-in from moving here, unless it has arrived.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
        ])),
        config_schema: json!({ "type": "object" }),
        observability: Vec::new(),
        identity_scope: Vec::new(),
     }, agent_move::provider_role()])
    // Empty AND explicit. This module consumes no other module's surface, and an empty
    // `consumes` is the tripwire that says so: a capability arriving here later has to
    // pass through this line.
    .consumes(Vec::new());

    for &(name, title) in operation_titles::ALL.iter().chain(&manage_phone::TITLES) {
        builder = builder
            .operation_title(name, title)
            .expect("operation titles are valid literals for declared operations");
    }
    let mut manifest = builder
        .operation_requires("connectors.watch", vec!["connectors.list".to_owned()])
        .expect("connectors.watch requires a declared inventory read")
        .operation_requires(secret_watch::OP, vec![secret_phone::LIST_OP.to_owned()])
        .expect("secret.watch requires the declared Secrets page read")
        .operation_requires("secret.deposit", vec!["secret.deposit_keys".to_owned()])
        .expect("secret.deposit requires declared deposit keys")
        .operation_requires("key.deposit", vec!["secret.deposit_keys".to_owned()])
        .expect("key.deposit requires declared deposit keys")
        .operation_requires(
            "operator.request_status",
            vec!["operator.request".to_owned()],
        )
        .expect("operator.request_status requires a declared request")
        .build();
    // Only the enrollment signing question names this operation. Ordinary admin
    // questions remain undeclared and still follow the terminal safety level.
    manifest.confirm_operations = Some(vec![OP_ADMIN_OP.to_owned()]);
    manifest
}
