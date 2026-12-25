//! The tamper-evident, HMAC-keyed audit chain for vault mutations.
//!
//! Every durable mutation appends one [`AuditEntry`] in the same fenced transaction
//! as the mutation itself. Each entry carries an `entry_mac` computed over the
//! previous entry's mac plus this entry's fields, so the log is a hash chain: any
//! edit to a past entry invalidates every later mac.
//!
//! The chain is HMAC-keyed (not a plain hash) with an independently generated random
//! key, persisted in `vault_secrets` sealed under the master key. Master-key rotation
//! rewraps that same audit key, preserving verification of the existing chain.
//! A key-less attacker who rewrites the whole `audit_log` table could
//! recompute a plain SHA-256 chain and erase their tracks; they cannot recompute
//! the HMACs without the audit key, so the forensic record's tamper-evidence rests
//! on the SAME trust boundary as the record encryption. (An attacker who HAS the
//! master key would write through the admin CLI anyway, so this is the right
//! boundary.)

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// The genesis predecessor mac for the first chain entry (a fixed, non-secret
/// constant — the chain's anchor).
pub const GENESIS_MAC: &str = "genesis";

const PAYLOAD_KEY_DOMAIN: &[u8] = b"cortexkit-credentials/audit-payload-key/v1";

/// Fingerprint confidential audit payloads without exposing a verifier for offline
/// guesses. A separate key domain keeps payload MACs distinct from chain MACs;
/// deriving from the stable audit key preserves fingerprints across master-key rotation.
pub(crate) fn payload_fingerprint(audit_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut derivation =
        <HmacSha256 as Mac>::new_from_slice(audit_key).expect("HMAC accepts a 32-byte key");
    derivation.update(PAYLOAD_KEY_DOMAIN);
    let key = Zeroizing::new(<[u8; 32]>::from(derivation.finalize().into_bytes()));
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key.as_ref()).expect("HMAC accepts a 32-byte key");
    mac.update(payload);
    mac.finalize().into_bytes().into()
}

/// What kind of mutation an audit entry records. Op-typed so the chain accounts for
/// every record-version change and an unexplained bump is a detectable gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOp {
    /// Daemon bootstrap generated the reserved HPKE deposit receiver.
    SecretDepositKeyCreate,
    FleetKeyCreate,
    FleetEpochMint,
    FleetEpochCommit,
    FleetEpochDiscard,
    FleetEpochImport,
    FleetEpochWrapFor,
    FleetRemoval,
    FleetRemovalEnded,
    FleetNameCurrent,
    FleetAdopt,
    FleetDrop,
    FleetDesktopKeyRegister,
    FleetDesktopKeyReplace,
    FleetDesktopKeyRemove,
    /// Connected Devices said that this computer was removed from the person's account.
    FleetComputerRemoved,
    /// Connected Devices no longer says so.
    FleetComputerReturned,
    ApproverKeyCreate,
    ApproverKeySign,
    ApproverKeyDelete,
    ApproverTapKeyCreate,
    ApproverTapKeyDelete,
    ApproverTapSigned,
    SecretPhoneGateSet,
    SecretMultiHostSet,
    SecretBasicAuthSet,
    SecretLocalProgramsSet,
    /// Earlier versions wrote this when the operator allowed or refused desktop approvals
    /// sent without a device key. Nothing writes it now; it stays here because stored rows
    /// carry the name and the runbook has to explain it.
    SecretDevDesktopApprovalsSet,
    SecretDesktopConfirmSet,
    SshKeyAgentAllow,
    SshKeyAgentDeny,
    /// The operator set or cleared `secrets.home_member`, the vault that holds agent secrets.
    SecretHomeSet,
    SecretPhoneRegister,
    SecretPhoneReplace,
    SecretStore,
    SecretGrantCreate,
    SecretDelete,
    SecretGrantRevoke,
    SecretGrantExpire,
    SecretFirstRelease,
    SecretLocalRelease,
    SecretSshSign,
    SecretQuarantine,
    /// The vault's secret permissions moved from `forwarded` to `fleet`.
    SecretPermissionSwitch,

    GhManifestPropose,
    GhManifestProposalState,
    GhManifestSign,
    GhManifestStore,
    AgentPolicySign,
    AgentPolicyStore,
    AgentPolicySwitch,
    GhBindingChange,
    // Older vaults wrote these operations; keep their names for audit reads and verification.
    BrokerActionRequest,
    BrokerActionApprove,
    BrokerActionWithdraw,
    BrokerActionIssue,
    GhManifestActivation,
    GhManifestRetire,
    GhManifestOneTapSet,
    GitHubAppRelaySlotOpen,
    InstallationToken,
    GitHubAppCreateComplete,
    GitHubAppInstalled,
    GitHubAppRelayRetry,
    AccountBackupEnableToken,
    GitHubAppWebhookRotate,
    /// The operator recorded a hand-saved App's owner from the active signed policy.
    GitHubAppOwnerRecord,
    AgentMoveIn,
    AgentMoveOut,

    /// A module creates a cookie row, recording itself as the immutable creator.
    DepositCookieCreate,
    /// A module replaces a cookie whose recorded creator matches that module.
    DepositCookieReplace,
    ModuleSecretCreate,
    ModuleSecretReplace,
    ModuleSecretDelete,
    ModuleSecretMove,
    /// A create-only `put` (a new credential).
    Put,
    /// An import of a credential from a source format.
    Import,
    /// A vault-native first-party OAuth login: the operator minted an INDEPENDENT
    /// grant directly into the vault (distinct from `Import`, which ingests a token
    /// another custodian minted). Kept separate so forensics can tell a native mint
    /// from a foreign import without inference.
    Login,
    /// An overwrite under a compare-and-set.
    Overwrite,
    /// A non-secret account identity update that re-seals the existing credential
    /// material without replacing it.
    SetIdentity,
    /// An authoritative invalidate (revoke).
    Invalidate,
    /// A master-key rotation (rewrap).
    RotateMasterKey,
    /// The vault kept its first recovery key.
    RecoveryKeyCreated,
    /// The vault changed its kept recovery key.
    RecoveryKeyReplaced,
    /// An operator discarded an unfinished recovery change. No new key was kept.
    RecoveryKeyChangeDiscarded,
    /// A sealed recovery key was released for publication.
    RecoveryKeyExported,
    /// A recovery key was sealed for a passkey file, whether or not the file was delivered.
    RecoveryKeyPasskeyExported,
    /// The vault kept a recovery key imported by the operator.
    RecoveryKeyImported,
    /// The operator authenticated a wrapped master key for recovery.
    RecoveryUsed,
    /// The vault served Engram's derived recovery key.
    RecoveryDerivedKeyServed,
    /// A vault-owned refresh that committed new tokens.
    RefreshCommit,
    /// A provider JWT made from a token key; no credential version changes.
    TokenKeyMint,
    /// Applying a verified sync list created, changed or removed a local row.
    SyncApply,
    /// A live sync item repaired an unreadable local row.
    SyncRepair,
    /// A peer's replace note retired an item this vault owned.
    SyncReplaced,
    /// A copy made during hand-over or restore was superseded by its source history.
    SyncHandoverStale,
    /// An operator kept a live sync candidate and dismissed the other copies.
    SyncResolve,
    /// An operator acknowledged a hand-over that could not read its retained list.
    SyncClearCondition,
    FlowGrantBind,
    FlowPinsCarried,
    /// A consumer-reported auth failure that marked the credential needs_reauth.
    ReportAuthFailure,
    /// A consumer set or replaced a provider login condition.
    ReportCondition,
    /// A consumer or operator removed a provider login condition.
    ClearCondition,
    /// A credential row was permanently removed (its audit history is retained —
    /// removal deletes the row, never the chain).
    Remove,
    /// An operator cleared `needs_reauth` back to active WITHOUT touching the stored
    /// material — the assertion that the credential was marked dead in error.
    ///
    /// Distinct from `Put`/`Overwrite` on purpose: those replace the secret, this one
    /// only contradicts a verdict about it. An incident review asking "was this
    /// credential re-keyed or merely un-marked?" gets different answers, and the chain
    /// has to be able to tell them apart.
    Reactivate,
    /// A capability handle was minted.
    MintHandle,
    /// A capability handle (or all for a credential) was revoked.
    RevokeHandle,
    /// A read-surface fetch anomaly was detected (an enumeration/rate alarm). Not a
    /// mutation, but recorded durably so the anomaly survives the connection.
    FetchAnomaly,
    /// A signing key opted into per-signature history. Signed bytes are published
    /// with the signature, so their plain SHA-256 lets readers check the exact payload
    /// against the audit row without a vault key. The key id is derived from the public
    /// key, not stored here: a sign row belongs to the key generation installed by
    /// the most recent put/overwrite row for its credential id. Chain order places
    /// signatures on either side of a replacement; normal rotation uses a new id.
    Sign,
    /// One `credential.seal`: an auth-mode HPKE seal under a vault-held KEM key. Every
    /// seal writes one row, before the ciphertext is returned, because a sealed message
    /// is attributed to this key by whoever opens it. `payload_hash` is a keyed fingerprint
    /// of the plaintext, never its bytes. Like a sign row, it belongs to the key generation
    /// installed by the most recent put/overwrite row for its credential id.
    Seal,
    /// A principal-scoped operation grant was created.
    GrantCreate,
    /// A principal-scoped operation grant was revoked.
    GrantRevoke,
    /// The desktop requested an enrollment or grant approval.
    AccessRequest,
    /// A paired device or the confirmed desktop approved an enrollment or grant request.
    AccessApproval,
    /// A module's last-seen declaration changed; payload_hash is SHA-256 of grants_json.
    DeclarationSeen,
    /// A module's last-seen settings refs changed; payload_hash is SHA-256 of refs_json.
    SettingsRefsSeen,
    /// A credential's authorization categories changed.
    SetCategory,
    /// A credential's operator-assigned catalog provider ids changed.
    SetProviders,
    /// Fixed gateway settings were enrolled alongside the credential's birth row.
    GatewayCreate,
    /// Defaults for future keys of an operator-registered API-key service changed.
    ProviderSet,
    ProviderRemove,
    /// An operator assertion of a subscription tier changed or was cleared.
    SetPlan,
    SetChargeBasis,
    SetThisComputerOnly,
    /// A provider observation changed the plan sealed with a long-lived login.
    DetectedPlan,
    LearnOrg,
    /// Migration 10 assigned a category while converting schema-9 selectors.
    /// An operator approved a pending consumer enrollment.
    EnrollApprove,
    /// An operator set or cleared an approved enrollment's display name.
    EnrollLabel,
    /// An operator denied a pending consumer enrollment.
    EnrollDeny,
    /// An operator revoked one enrolled-consumer incarnation.
    EnrollRevoke,
    /// A consumer rotated its own bearer token.
    EnrollRotate,
    /// An operator minted a replacement enrollment token.
    EnrollReissue,
    /// Migration 10 applied the category backfill.
    CategoryMigrate,
    /// A named approver approved a specific artifact, identified by the SHA-256 of its
    /// EXACT BYTES, before a signing window was opened for it.
    ///
    /// NOT A MUTATION OF ANY CREDENTIAL, and deliberately in the chain anyway. Signing
    /// writes nothing by default — `credential.sign` is reachable in a loop by any
    /// handle holder, and a durable write per call grows the untrimmable chain without
    /// bound. Keys with `audit_each_signature` opt into that cost; other keys retain
    /// the approval-window evidence instead:
    ///
    ///   approval        payload_hash = SHA-256(artifact bytes), actor = approver
    ///   mint_handle     opens the signing window
    ///     ... signatures happen here, unrecorded and unbounded ...
    ///   revoke_handle   closes it
    ///
    /// The approval and the published signature MEET AT THE HASH: the chain proves who
    /// approved bytes H before the key was reachable, and the signature proves the key
    /// signed bytes H. A signature whose hash has no approval entry is then visible as
    /// an ABSENCE rather than merely undocumented.
    ///
    /// What it deliberately does not prove: that exactly one signature happened inside
    /// the window. An unrevoked handle is that gap, which is why a mint with no matching
    /// revoke is an unfinished ceremony rather than a harmless leftover.
    Approval,
    /// The home vault released an access token for one of its rotating logins to another
    /// member's vault. Written once per (member, credential, record version, stored
    /// material), never once per fetch. Actor: the member id. `payload_hash`: see
    /// [`crate::federation::remote_issue_payload_hash`].
    RemoteIssue,
    /// This vault committed a sealed static-key transfer to another member, before any
    /// delivery attempt. Actor: the receiver member id.
    TransferOut,
    /// This vault accepted a sealed static-key transfer and created the record. Actor:
    /// the sender member id.
    TransferIn,
    /// A transfer was rejected: on the receiver, a pending transfer (actor: sender); on
    /// the sender, an outgoing transfer abandoned after a key replacement (actor:
    /// receiver).
    TransferReject,
    /// A member grant (another member's vault may read a token or deliver a transfer)
    /// was created or its pairing id replaced. Actor: the member id for operator
    /// grants, or `vault` for Callosum sharing-switch reconciliation.
    MemberGrantCreate,
    /// A member grant was revoked. Actor: the member id for operator grants, or
    /// `vault` for Callosum sharing-switch reconciliation.
    MemberGrantRevoke,
    /// A remote record was registered. Actor: the home member id for operator
    /// records, or `vault` for home-watch reconciliation.
    RemoteAdd,
    /// A remote record was updated in place by home-watch reconciliation. Actor: `vault`.
    RemoteUpdate,
    /// A remote record was removed. Actor: the home member id for operator
    /// records, or `vault` for home-watch reconciliation.
    RemoteRemove,
    /// The federation member-mapping gate was switched on or off.
    FederationGateSet,
    /// The vault's own member id was set or changed.
    FederationSelfSet,
    /// The config file changed the applied automatic login-sharing setting.
    LoginSharingSet,
}

impl AuditOp {
    /// The stable wire/storage string for this op.
    pub fn as_str(self) -> &'static str {
        match self {
            AuditOp::SecretDepositKeyCreate => "secret_deposit_key_create",
            AuditOp::FleetKeyCreate => "fleet_key_create",
            AuditOp::FleetEpochMint => "fleet_epoch_mint",
            AuditOp::FleetEpochCommit => "fleet_epoch_commit",
            AuditOp::FleetEpochDiscard => "fleet_epoch_discard",
            AuditOp::FleetEpochImport => "fleet_epoch_import",
            AuditOp::FleetEpochWrapFor => "fleet_epoch_wrap_for",
            AuditOp::FleetRemoval => "fleet_removal",
            AuditOp::FleetRemovalEnded => "fleet_removal_ended",
            AuditOp::FleetNameCurrent => "fleet_name_current",
            AuditOp::FleetAdopt => "fleet_adopt",
            AuditOp::FleetDrop => "fleet_drop",
            AuditOp::FleetDesktopKeyRegister => "fleet_desktop_key_register",
            AuditOp::FleetDesktopKeyReplace => "fleet_desktop_key_replace",
            AuditOp::FleetDesktopKeyRemove => "fleet_desktop_key_remove",
            AuditOp::FleetComputerRemoved => "fleet_computer_removed",
            AuditOp::FleetComputerReturned => "fleet_computer_returned",
            AuditOp::ApproverKeyCreate => "approver_key_create",
            AuditOp::ApproverKeySign => "approver_key_sign",
            AuditOp::ApproverKeyDelete => "approver_key_delete",
            AuditOp::ApproverTapKeyCreate => "approver_tap_key_create",
            AuditOp::ApproverTapKeyDelete => "approver_tap_key_delete",
            AuditOp::ApproverTapSigned => "approver_tap_signed",
            AuditOp::SecretPhoneGateSet => "secret_phone_gate_set",
            AuditOp::SecretMultiHostSet => "secret_multi_host_set",
            AuditOp::SecretBasicAuthSet => "secret_basic_auth_set",
            AuditOp::SecretLocalProgramsSet => "secret_local_programs_set",
            AuditOp::SecretDevDesktopApprovalsSet => "secret_dev_desktop_approvals_set",
            AuditOp::SecretDesktopConfirmSet => "secret_desktop_confirm_set",
            AuditOp::SshKeyAgentAllow => "ssh_key_agent_allow",
            AuditOp::SshKeyAgentDeny => "ssh_key_agent_deny",
            AuditOp::SecretHomeSet => "secret_home_set",
            AuditOp::SecretPhoneRegister => "secret_phone_register",
            AuditOp::SecretPhoneReplace => "secret_phone_replace",
            AuditOp::SecretStore => "secret_store",
            AuditOp::SecretGrantCreate => "secret_grant_create",
            AuditOp::SecretDelete => "secret_delete",
            AuditOp::SecretGrantRevoke => "secret_grant_revoke",
            AuditOp::SecretGrantExpire => "secret_grant_expire",
            AuditOp::SecretFirstRelease => "secret_first_release",
            AuditOp::SecretLocalRelease => "secret_local_release",
            AuditOp::SecretSshSign => "secret_ssh_sign",
            AuditOp::SecretQuarantine => "secret_quarantine",
            AuditOp::SecretPermissionSwitch => "secret_permission_switch",

            AuditOp::GhManifestPropose => "gh_manifest_propose",
            AuditOp::GhManifestProposalState => "gh_manifest_proposal_state",
            AuditOp::GhManifestSign => "gh_manifest_sign",
            AuditOp::GhManifestStore => "gh_manifest_store",
            AuditOp::AgentPolicySign => "agent_policy_sign",
            AuditOp::AgentPolicyStore => "agent_policy_store",
            AuditOp::AgentPolicySwitch => "agent_policy_switch",
            AuditOp::GhBindingChange => "gh_binding_change",
            AuditOp::BrokerActionRequest => "broker_action_request",
            AuditOp::BrokerActionApprove => "broker_action_approve",
            AuditOp::BrokerActionWithdraw => "broker_action_withdraw",
            AuditOp::BrokerActionIssue => "broker_action_issue",
            AuditOp::GhManifestActivation => "gh_manifest_activation",
            AuditOp::GhManifestRetire => "gh_manifest_retire",
            AuditOp::GhManifestOneTapSet => "gh_manifest_one_tap_set",
            AuditOp::GitHubAppRelaySlotOpen => "github_app.relay_slot_open",
            AuditOp::InstallationToken => "credential.installation_token",
            AuditOp::GitHubAppCreateComplete => "github_app.create_complete",
            AuditOp::GitHubAppInstalled => "github_app.installed",
            AuditOp::GitHubAppRelayRetry => "github_app.relay_retry",
            AuditOp::AccountBackupEnableToken => "account.backup_enable_token",
            AuditOp::GitHubAppWebhookRotate => "github_app.webhook_rotate",
            AuditOp::GitHubAppOwnerRecord => "github_app.owner_record",
            AuditOp::AgentMoveIn => "agent_move_in",
            AuditOp::AgentMoveOut => "agent_move_out",

            AuditOp::DepositCookieCreate => "deposit_cookie_create",
            AuditOp::DepositCookieReplace => "deposit_cookie_replace",
            AuditOp::ModuleSecretCreate => "module_secret_create",
            AuditOp::ModuleSecretReplace => "module_secret_replace",
            AuditOp::ModuleSecretDelete => "module_secret_delete",
            AuditOp::ModuleSecretMove => "module_secret_move",
            AuditOp::Put => "put",
            AuditOp::Import => "import",
            AuditOp::Login => "login",
            AuditOp::Overwrite => "overwrite",
            AuditOp::SetIdentity => "set_identity",
            AuditOp::Invalidate => "invalidate",
            AuditOp::RotateMasterKey => "rotate_master_key",
            AuditOp::RecoveryKeyCreated => "recovery_key_created",
            AuditOp::RecoveryKeyReplaced => "recovery_key_replaced",
            AuditOp::RecoveryKeyChangeDiscarded => "recovery_key_change_discarded",
            AuditOp::RecoveryKeyExported => "recovery_key_exported",
            AuditOp::RecoveryKeyPasskeyExported => "recovery_key_passkey_exported",
            AuditOp::RecoveryKeyImported => "recovery_key_imported",
            AuditOp::RecoveryUsed => "recovery_used",
            AuditOp::RecoveryDerivedKeyServed => "recovery_derived_key_served",
            AuditOp::RefreshCommit => "refresh_commit",
            AuditOp::TokenKeyMint => "token_key_mint",
            AuditOp::SyncApply => "sync_apply",
            AuditOp::SyncRepair => "sync_repair",
            AuditOp::SyncReplaced => "sync_replaced",
            AuditOp::SyncHandoverStale => "sync_handover_stale",
            AuditOp::SyncResolve => "sync_resolve",
            AuditOp::SyncClearCondition => "sync_clear_condition",
            AuditOp::FlowGrantBind => "flow_grant_bind",
            AuditOp::FlowPinsCarried => "flow_pins_carried",
            AuditOp::ReportAuthFailure => "report_auth_failure",
            AuditOp::ReportCondition => "report_condition",
            AuditOp::ClearCondition => "clear_condition",
            AuditOp::Remove => "remove",
            AuditOp::Reactivate => "reactivate",
            AuditOp::MintHandle => "mint_handle",
            AuditOp::RevokeHandle => "revoke_handle",
            AuditOp::FetchAnomaly => "fetch_anomaly",
            AuditOp::Sign => "sign",
            AuditOp::Seal => "seal",
            AuditOp::GrantCreate => "grant_create",
            AuditOp::GrantRevoke => "grant_revoke",
            AuditOp::AccessRequest => "access_request",
            AuditOp::AccessApproval => "access_approval",
            AuditOp::DeclarationSeen => "declaration_seen",
            AuditOp::SettingsRefsSeen => "settings_refs_seen",
            AuditOp::SetCategory => "set_category",
            AuditOp::SetProviders => "set_providers",
            AuditOp::GatewayCreate => "gateway_create",
            AuditOp::ProviderSet => "provider_set",
            AuditOp::ProviderRemove => "provider_remove",
            AuditOp::SetPlan => "set_plan",
            AuditOp::SetChargeBasis => "set_charge_basis",
            AuditOp::SetThisComputerOnly => "set_this_computer_only",
            AuditOp::DetectedPlan => "detected_plan",
            AuditOp::LearnOrg => "learn_org",
            AuditOp::EnrollApprove => "enroll.approve",
            AuditOp::EnrollLabel => "enroll.label",
            AuditOp::EnrollDeny => "enroll.deny",
            AuditOp::EnrollRevoke => "enroll.revoke",
            AuditOp::EnrollRotate => "enroll.rotate",
            AuditOp::EnrollReissue => "enroll.reissue",
            AuditOp::CategoryMigrate => "category.migrate",
            AuditOp::Approval => "approval",
            AuditOp::RemoteIssue => "remote_issue",
            AuditOp::TransferOut => "transfer_out",
            AuditOp::TransferIn => "transfer_in",
            AuditOp::TransferReject => "transfer_reject",
            AuditOp::MemberGrantCreate => "member_grant_create",
            AuditOp::MemberGrantRevoke => "member_grant_revoke",
            AuditOp::RemoteAdd => "remote_add",
            AuditOp::RemoteUpdate => "remote_update",
            AuditOp::RemoteRemove => "remote_remove",
            AuditOp::FederationGateSet => "federation_gate_set",
            AuditOp::FederationSelfSet => "federation_self_set",
            AuditOp::LoginSharingSet => "login_sharing_set",
        }
    }
}

/// The stable diagnostic kind stored in `auth_events.kind`.
///
/// Unlike [`AuditOp`] and [`AlarmReason`], these observations are not part of the
/// tamper-evident audit chain. They explain authentication failures and refusals in a
/// separate, prunable diagnostics table.
macro_rules! auth_event_kinds {
    ($( $(#[$doc:meta])* $variant:ident => $wire:literal, )*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum AuthEventKind { $( $(#[$doc])* $variant, )* }
        impl AuthEventKind {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];
            pub const fn as_str(self) -> &'static str { match self { $(Self::$variant => $wire,)* } }
        }
    };
}

auth_event_kinds! {
    /// A secret operation refusal, including create-only phone-key conflicts.
    SecretUseRefusal => "secret_use_refusal",
    /// A secret call this vault forwarded to the secret home, with its outcome code.
    SecretForward => "secret_forward",
    /// A provider refresh attempt failed without producing a committed replacement.
    RefreshFailed => "refresh_failed",
    /// A login that can't be renewed was latched as `needs_reauth`: after a stale report,
    /// or, with the detail `token_ended`, because its token reached its known end.
    StaleNonrefreshableLatch => "stale_nonrefreshable_latch",
    /// A consumer report marked a refreshable credential stale for its next read.
    ConsumerReportStale => "consumer_report_stale",
    /// A consumer report immediately latched a non-refreshable credential.
    ConsumerReportLatch => "consumer_report_latch",
    /// A provider condition report passed admission checks, whether or not it applied.
    ConsumerReportCondition => "consumer_report_condition",
    /// A consumer condition clear passed admission, whether or not it applied.
    ConsumerClearCondition => "consumer_clear_condition",
    /// A principal-scoped read was refused; the detail names the internal reason.
    ScopedReadRefusal => "scoped_read_refusal",
    /// The FIRST time a principal successfully exercised a grant over a credential.
    ///
    /// Written once per (principal, credential, operation) and never again. This is not
    /// a log: the table trims at 64 rows per credential, so a per-call success row would
    /// EVICT the refusal rows that answer why something stopped working -- a high-volume
    /// success is the least interesting thing in the table and would push out the most
    /// interesting.
    ///
    /// It exists because the audit could record only REFUSALS, which makes two states
    /// indistinguishable: a consumer whose scoped calls work, and a consumer that never
    /// makes any. Measured 2026-09-19: `prefrontal-core` held three grants over 22
    /// credentials with 467 refreshes in 24h, and 23 live capability handles on the same
    /// credentials explained every one of them equally well. The data could not answer
    /// whether a single scoped call had ever succeeded.
    ///
    /// The operator question it answers is "is this grant actually exercised, or is the
    /// consumer silently on another path" -- the reach column's question one level up.
    /// A grant reaching 17 credentials that nothing has ever used looks, today, exactly
    /// like one in constant use.
    ScopedFirstUse => "scoped_first_use",
    /// Startup reconciliation forced a credential to `needs_reauth`.
    ReconcileNeedsReauth => "reconcile_needs_reauth",
    /// A successful GitHub App mint observed changed installation permissions.
    GithubAppPermissionsChanged => "github_app_permissions_changed",
    /// A read found a consumer's stale mark but served the current token without a
    /// refresh, because that token was written inside the report cooldown. Written at
    /// most once per credential version, never once per read.
    StaleRefreshDeferred => "stale_refresh_deferred",
    /// A bounded consumer-enrollment diagnostic with a fixed, non-secret subject.
    Enrollment => "enrollment",
}

/// The consumer-asserted, unverified source of a reported authentication failure.
///
/// This is separate from vault-observed `AuthEventKind` and `detail`: the vault records
/// what the reporter claims about its own path, without vouching for that claim. The
/// closed set ensures consumer input can never become durable plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReporterSource {
    Direct,
    RelayStatusField,
    RelayMessageParse,
    Unrecognised,
}

impl ReporterSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::RelayStatusField => "relay_status_field",
            Self::RelayMessageParse => "relay_message_parse",
            Self::Unrecognised => "unrecognised",
        }
    }

    pub fn from_wire(value: &str) -> Self {
        match value {
            "direct" => Self::Direct,
            "relay_status_field" => Self::RelayStatusField,
            "relay_message_parse" => Self::RelayMessageParse,
            _ => Self::Unrecognised,
        }
    }
}

/// Why an audit entry is flagged as an alarm (a detected anomaly). `None` for a
/// normal entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmReason {
    /// An existing credential was overwritten without a compare-and-set guard.
    OverwriteWithoutCas,
    /// A connection's credential-fetch rate/spread crossed the anomaly threshold.
    FetchRateAnomaly,
    /// An administrative write occurred (always flagged so admin activity is loud).
    AdminWrite,
    /// Boot reconciliation found a stored refresh token whose hash did NOT match the
    /// dangling intent's recorded hash — a write landed without clearing the intent
    /// (an interrupted-rotation corruption / rogue-write guard). Alarmed so this tamper
    /// signal is durable and loud in the chain, not a silent generic invalidate.
    ReconcileHashMismatch,
}

impl AlarmReason {
    pub fn as_str(self) -> &'static str {
        match self {
            AlarmReason::OverwriteWithoutCas => "overwrite_without_cas",
            AlarmReason::FetchRateAnomaly => "fetch_rate_anomaly",
            AlarmReason::AdminWrite => "admin_write",
            AlarmReason::ReconcileHashMismatch => "reconcile_hash_mismatch",
        }
    }
}

/// Who is performing a mutation, under what op, and whether it should alarm —
/// threaded into each store mutation so the audit entry it appends (atomically, in
/// the mutation's own transaction) records all three. The credential id and payload
/// hash come from the mutation's own data.
#[derive(Debug, Clone, Copy)]
pub struct AuditCtx<'a> {
    /// The op recorded for this mutation. Distinguishes e.g. a `put` from an
    /// `import` even though both go through the same create path.
    pub op: AuditOp,
    /// The actor: `"conn-N"` for a daemon read-surface action, `"offline-cli"` for an
    /// admin CLI write, `"route-admin"` for an admin write through the running daemon,
    /// or `"vault"` for a vault-owned action (refresh, reconciliation).
    ///
    /// `N` in `"conn-N"` is the ROUTE CHANNEL NUMBER, which is assigned to a route
    /// binding and reused as bindings come and go. It is not a consumer identity and
    /// cannot be read as one: rows sharing a number are not necessarily the same
    /// caller, and one caller across reconnects may appear under several.
    pub actor: &'a str,
    /// An alarm reason when this mutation should be flagged (every admin write is
    /// flagged `AdminWrite`; a blind overwrite is `OverwriteWithoutCas`).
    pub alarm: Option<AlarmReason>,
}

impl AuditCtx<'_> {
    /// A vault-owned action (refresh commit, reconciliation): no alarm.
    pub fn vault(op: AuditOp) -> AuditCtx<'static> {
        AuditCtx {
            op,
            actor: "vault",
            alarm: None,
        }
    }

    /// An admin CLI write: always alarmed so admin activity is loud.
    pub fn admin(op: AuditOp) -> AuditCtx<'static> {
        AuditCtx {
            op,
            actor: "offline-cli",
            alarm: Some(AlarmReason::AdminWrite),
        }
    }

    /// An admin write that arrived over the running module's authenticated route
    /// admin surface (master-key challenge-response), rather than the offline CLI
    /// taking the lease. Always alarmed like any admin write; the actor names the
    /// authenticated origin so the audit trail distinguishes a live module-driven
    /// admin op from an offline-CLI one. The caller passes a stable actor string
    /// (e.g. "route-admin" or "route-admin/gen-N"); it is truthful provenance, not
    /// a caller-chosen free-form label — the module derives it, not the client.
    pub fn route_admin(op: AuditOp, actor: &str) -> AuditCtx<'_> {
        AuditCtx {
            op,
            actor,
            alarm: Some(AlarmReason::AdminWrite),
        }
    }
}

/// The data of one audit entry, BEFORE it is sequenced and chained. The store
/// assigns `seq`/`prev_mac` and computes `entry_mac` at append time.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    /// The mutation kind.
    pub op: AuditOp,
    /// The credential or audience affected, if the operation has one.
    pub credential_id: Option<String>,
    /// Hex commitment to the affected payload, if applicable. Confidential bytes
    /// use a keyed fingerprint; sign rows use plain SHA-256 because signed bytes
    /// are published with the signature. Public identifiers and approval manifests
    /// also use plain hashes. Historical confidential rows may still contain unkeyed hashes.
    pub payload_hash: Option<String>,
    /// Who performed it: a connection id (daemon read-surface action) or
    /// `"offline-cli"` (an admin CLI write).
    pub actor: String,
    /// An alarm reason when this entry records a detected anomaly.
    pub alarm: Option<AlarmReason>,
}

/// Public manifest metadata committed by each manifest-specific audit operation.
/// Signatures commit the manifest directly; other operations frame each field so
/// different field boundaries cannot produce the same commitment.
pub enum GhManifestAudit<'a> {
    Propose {
        proposal_id: &'a str,
        agent_id: &'a str,
        repo: &'a str,
        base_version: i64,
        manifest_sha256: &'a str,
        statement_sha256: &'a str,
    },
    ProposalState {
        proposal_id: &'a str,
        from: &'a str,
        to: &'a str,
    },
    Sign {
        credential_id: &'a str,
        manifest_sha256: &'a str,
    },
    Store {
        version: i64,
        source: &'a str,
        manifest_sha256: &'a str,
    },
    Activation {
        member_id: &'a str,
        version: i64,
        verdict: &'a str,
    },
    Retire {
        member_id: &'a str,
        retired_at_ms: i64,
    },
}

impl GhManifestAudit<'_> {
    /// Preserve the caller's actor and alarm, but derive the operation and subject
    /// from the committed metadata rather than trusting a separate operation tag.
    pub fn record(self, actor: &str, alarm: Option<AlarmReason>) -> AuditRecord {
        let (op, subject, payload_hash) = match self {
            Self::Propose {
                proposal_id,
                agent_id,
                repo,
                base_version,
                manifest_sha256,
                statement_sha256,
            } => (
                AuditOp::GhManifestPropose,
                format!("gh-manifest-proposal|{proposal_id}"),
                hash_framed_fields(&[
                    agent_id,
                    repo,
                    &base_version.to_string(),
                    manifest_sha256,
                    statement_sha256,
                ]),
            ),
            Self::ProposalState {
                proposal_id,
                from,
                to,
            } => (
                AuditOp::GhManifestProposalState,
                format!("gh-manifest-proposal|{proposal_id}"),
                hash_framed_fields(&[from, to]),
            ),
            Self::Sign {
                credential_id,
                manifest_sha256,
            } => (
                AuditOp::GhManifestSign,
                credential_id.to_owned(),
                manifest_sha256.to_owned(),
            ),
            Self::Store {
                version,
                source,
                manifest_sha256,
            } => (
                AuditOp::GhManifestStore,
                format!("gh-manifest|{version}"),
                hash_framed_fields(&[source, manifest_sha256]),
            ),
            Self::Activation {
                member_id,
                version,
                verdict,
            } => (
                AuditOp::GhManifestActivation,
                format!("gh-manifest-activation|{member_id}"),
                hash_framed_fields(&[&version.to_string(), verdict]),
            ),
            Self::Retire {
                member_id,
                retired_at_ms,
            } => (
                AuditOp::GhManifestRetire,
                format!("gh-manifest-activation|{member_id}"),
                hash_framed_fields(&[&retired_at_ms.to_string()]),
            ),
        };
        AuditRecord {
            op,
            credential_id: Some(subject),
            payload_hash: Some(payload_hash),
            actor: actor.to_owned(),
            alarm,
        }
    }
}

fn hash_framed_fields(fields: &[&str]) -> String {
    use sha2::{Digest, Sha256};

    let mut bytes = Vec::new();
    for field in fields {
        crate::agent_secret::push_field(&mut bytes, field.as_bytes());
    }
    hex(&Sha256::digest(bytes))
}

/// Commit the policy bytes at signing and bind them to their manifest at storage.
pub enum AgentPolicyAudit<'a> {
    Sign {
        credential_id: &'a str,
        policy_sha256: &'a str,
    },
    Store {
        version: i64,
        manifest_version: i64,
        source: &'a str,
        policy_sha256: &'a str,
    },
    Switch {
        version: i64,
        grant_id: &'a str,
        row_count: usize,
    },
    /// A vault that never held signed permissions began with approval cards.
    NewVault,
}

impl AgentPolicyAudit<'_> {
    pub fn record(self, actor: &str, alarm: Option<AlarmReason>) -> AuditRecord {
        let (op, subject, payload_hash) = match self {
            Self::Sign {
                credential_id,
                policy_sha256,
            } => (
                AuditOp::AgentPolicySign,
                credential_id.to_owned(),
                policy_sha256.to_owned(),
            ),
            Self::Store {
                version,
                manifest_version,
                source,
                policy_sha256,
            } => (
                AuditOp::AgentPolicyStore,
                format!("gh-manifest|{manifest_version}"),
                hash_framed_fields(&[
                    &version.to_string(),
                    &manifest_version.to_string(),
                    source,
                    policy_sha256,
                ]),
            ),
            Self::Switch {
                version,
                grant_id,
                row_count,
            } => (
                AuditOp::AgentPolicySwitch,
                format!("agent-policy-migration|{version}|{grant_id}|{row_count}"),
                hash_framed_fields(&[&version.to_string(), grant_id, &row_count.to_string()]),
            ),
            Self::NewVault => (
                AuditOp::AgentPolicySwitch,
                "authorization-mode|grants|new-vault".to_owned(),
                hash_framed_fields(&["grants", "new-vault"]),
            ),
        };
        AuditRecord {
            op,
            credential_id: Some(subject),
            payload_hash: Some(payload_hash),
            actor: actor.to_owned(),
            alarm,
        }
    }
}

/// Who moved this vault's secret permissions to `fleet`. The audit row names it, because
/// the move cannot be undone and nobody was asked about an automatic one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretSwitchStart {
    /// An operator ran `ck auth secret switch start`.
    Operator,
    /// The vault had no permission to lose and moved by itself.
    Automatic,
}

impl SecretSwitchStart {
    pub(crate) fn record(self, run_id: &str) -> AuditRecord {
        let (started, actor, alarm) = match self {
            Self::Operator => ("operator", "route-admin", Some(AlarmReason::AdminWrite)),
            Self::Automatic => ("automatic", "vault", None),
        };
        AuditRecord {
            op: AuditOp::SecretPermissionSwitch,
            credential_id: Some(format!("secret-permissions|{started}|{run_id}")),
            payload_hash: Some(hash_framed_fields(&["fleet", started, run_id])),
            actor: actor.to_owned(),
            alarm,
        }
    }
}

/// A fully chained audit entry as stored/read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub ts_ms: i64,
    pub op: String,
    pub credential_id: Option<String>,
    pub payload_hash: Option<String>,
    pub actor: String,
    pub alarm: bool,
    pub alarm_reason: Option<String>,
    pub prev_mac: String,
    pub entry_mac: String,
}

/// Generate a fresh CSPRNG audit-chain HMAC key. Created ONCE at vault init and
/// then SEALED under the master key (see the store's `vault_secrets`); the value is
/// stable across master-key rotations (only its wrapping key changes), so the chain
/// stays continuously verifiable. NEVER regenerated for an existing vault.
pub fn generate_audit_key() -> Result<[u8; 32], getrandom::Error> {
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k)?;
    Ok(k)
}

/// The MAC-covered content of one audit entry (everything the chain authenticates
/// except the audit key and the predecessor mac). Grouped so the mac computation
/// takes a single content view rather than a long positional argument list.
#[derive(Debug, Clone, Copy)]
pub struct MacFields<'a> {
    pub seq: i64,
    pub ts_ms: i64,
    pub op: &'a str,
    pub credential_id: Option<&'a str>,
    pub payload_hash: Option<&'a str>,
    pub actor: &'a str,
    pub alarm: bool,
    pub alarm_reason: Option<&'a str>,
}

/// Compute an entry's mac over its predecessor's mac and its own fields. The field
/// order and separators are fixed so the mac is reproducible for verification.
/// Optional fields use a fixed sentinel when absent so a missing value can never be
/// confused with an empty one.
pub fn compute_entry_mac(audit_key: &[u8; 32], prev_mac: &str, fields: &MacFields<'_>) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(audit_key).expect("HMAC accepts a 32-byte key");
    // Length-prefixed, sentinel-tagged field feed so no crafted field value can
    // shift a boundary or alias a missing value.
    feed(&mut mac, prev_mac.as_bytes());
    feed(&mut mac, &fields.seq.to_le_bytes());
    feed(&mut mac, &fields.ts_ms.to_le_bytes());
    feed(&mut mac, fields.op.as_bytes());
    feed_opt(&mut mac, fields.credential_id.map(str::as_bytes));
    feed_opt(&mut mac, fields.payload_hash.map(str::as_bytes));
    feed(&mut mac, fields.actor.as_bytes());
    feed(&mut mac, &[fields.alarm as u8]);
    feed_opt(&mut mac, fields.alarm_reason.map(str::as_bytes));
    let bytes = mac.finalize().into_bytes();
    hex(&bytes)
}

/// Verify a chain segment: each entry's mac recomputes from its predecessor and its
/// fields, and `prev_mac` links to the prior entry's `entry_mac`. The first entry's
/// `prev_mac` must be [`GENESIS_MAC`]. Returns the seq of the first broken entry, or
/// `None` if the whole segment verifies.
///
/// GUARANTEE AND ITS LIMIT: this makes the chain TAMPER-EVIDENT — no one without the
/// audit key can alter, reorder, or insert an interior entry without breaking a mac. It
/// is NOT rollback/truncation-resistant on its own: an attacker with write access to the
/// database (but not the key) can DELETE a suffix of the most recent entries, and the
/// remaining prefix still verifies cleanly (a valid shorter chain), with the next
/// legitimate append continuing from the truncated tip. Detecting suffix truncation
/// requires an EXTERNAL monotonic anchor (e.g. periodically recording `(last_seq,
/// tip_mac)` off-box); that is out of scope for the in-DB chain. Callers relying on the
/// audit log for non-repudiation must pair it with such an anchor.
pub fn verify_chain(audit_key: &[u8; 32], entries: &[AuditEntry]) -> Option<i64> {
    let mut expected_prev = GENESIS_MAC;
    for e in entries {
        if !entry_verifies(audit_key, expected_prev, e) {
            return Some(e.seq);
        }
        expected_prev = &e.entry_mac;
    }
    None
}

pub(crate) fn entry_verifies(audit_key: &[u8; 32], expected_prev: &str, e: &AuditEntry) -> bool {
    e.prev_mac == expected_prev
        && compute_entry_mac(
            audit_key,
            expected_prev,
            &MacFields {
                seq: e.seq,
                ts_ms: e.ts_ms,
                op: &e.op,
                credential_id: e.credential_id.as_deref(),
                payload_hash: e.payload_hash.as_deref(),
                actor: &e.actor,
                alarm: e.alarm,
                alarm_reason: e.alarm_reason.as_deref(),
            },
        ) == e.entry_mac
}

fn feed(mac: &mut HmacSha256, field: &[u8]) {
    mac.update(&(field.len() as u64).to_le_bytes());
    mac.update(field);
}

/// Feed an optional field: a leading tag byte (0 = absent, 1 = present) so a
/// missing value is distinct from an empty one.
fn feed_opt(mac: &mut HmacSha256, field: Option<&[u8]>) {
    match field {
        Some(bytes) => {
            mac.update(&[1u8]);
            feed(mac, bytes);
        }
        None => mac.update(&[0u8]),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed test audit key (in production this is a CSPRNG secret sealed under
    /// the master key; tests just need a deterministic key).
    fn test_key() -> [u8; 32] {
        [3u8; 32]
    }

    fn entry(seq: i64, prev: &str, ak: &[u8; 32]) -> AuditEntry {
        let op = "put";
        let cid = Some("opencode:anthropic");
        let ph = Some("abcd");
        let actor = "offline-cli";
        let mac = compute_entry_mac(
            ak,
            prev,
            &MacFields {
                seq,
                ts_ms: 1000 + seq,
                op,
                credential_id: cid,
                payload_hash: ph,
                actor,
                alarm: false,
                alarm_reason: None,
            },
        );
        AuditEntry {
            seq,
            ts_ms: 1000 + seq,
            op: op.into(),
            credential_id: cid.map(String::from),
            payload_hash: ph.map(String::from),
            actor: actor.into(),
            alarm: false,
            alarm_reason: None,
            prev_mac: prev.into(),
            entry_mac: mac,
        }
    }

    #[test]
    fn generated_audit_keys_differ() {
        let a = generate_audit_key().expect("csprng");
        let b = generate_audit_key().expect("csprng");
        assert_ne!(a, b, "fresh audit keys are distinct");
    }

    #[test]
    fn valid_chain_verifies() {
        let ak = test_key();
        let e1 = entry(1, GENESIS_MAC, &ak);
        let e2 = entry(2, &e1.entry_mac, &ak);
        let e3 = entry(3, &e2.entry_mac, &ak);
        assert_eq!(verify_chain(&ak, &[e1, e2, e3]), None);
    }

    #[test]
    fn tampered_entry_breaks_chain() {
        let ak = test_key();
        let e1 = entry(1, GENESIS_MAC, &ak);
        let mut e2 = entry(2, &e1.entry_mac, &ak);
        let e3 = entry(3, &e2.entry_mac, &ak);
        // Tamper with e2's payload_hash but keep its (now-stale) mac.
        e2.payload_hash = Some("deadbeef".into());
        assert_eq!(verify_chain(&ak, &[e1, e2, e3]), Some(2), "broken at e2");
    }

    #[test]
    fn reordered_entries_break_chain() {
        let ak = test_key();
        let e1 = entry(1, GENESIS_MAC, &ak);
        let e2 = entry(2, &e1.entry_mac, &ak);
        // e2 before e1: e2.prev_mac (e1's mac) != genesis.
        assert_eq!(verify_chain(&ak, &[e2, e1]), Some(2));
    }

    #[test]
    fn wrong_key_fails_verification() {
        let ak = test_key();
        let e1 = entry(1, GENESIS_MAC, &ak);
        let other = [9u8; 32];
        // A different audit key cannot reproduce the mac.
        assert_eq!(verify_chain(&other, &[e1]), Some(1));
    }

    #[test]
    fn optional_field_presence_changes_mac() {
        let ak = test_key();
        let base = MacFields {
            seq: 1,
            ts_ms: 1,
            op: "put",
            credential_id: None,
            payload_hash: None,
            actor: "a",
            alarm: false,
            alarm_reason: None,
        };
        let with = compute_entry_mac(
            &ak,
            "p",
            &MacFields {
                credential_id: Some(""),
                ..base
            },
        );
        let without = compute_entry_mac(&ak, "p", &base);
        assert_ne!(with, without, "absent != empty-present");
    }
}

#[cfg(test)]
mod vocabulary_documentation_tests {
    use super::{AlarmReason, AuditOp, AuthEventKind, ReporterSource};

    const RUNBOOK: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/operator-runbook.md"
    ));
    const WIRE_CONTRACT: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/wire-contract-v1.md"
    ));

    // These tests pin membership and spelling only. Finding a value somewhere in its
    // subsection cannot verify that the accompanying one-line meaning is correct.
    fn documented_subsection(heading: &str, positive_control: &str) -> &'static str {
        let start = RUNBOOK
            .find(heading)
            .unwrap_or_else(|| panic!("operator runbook is missing {heading}"));
        let after_heading = &RUNBOOK[start + heading.len()..];
        let end = after_heading
            .find("\n#### ")
            .or_else(|| after_heading.find("\n### "))
            .or_else(|| after_heading.find("\n## "))
            .unwrap_or(after_heading.len());
        let section = &after_heading[..end];
        assert!(
            section.contains(positive_control),
            "positive control {positive_control:?} is absent from {heading}; the doc scan would be vacuous"
        );
        section
    }

    fn assert_documented(section: &str, vocabulary: &str, value: &'static str) {
        assert!(
            section.contains(value),
            "{vocabulary} value {value:?} is missing from its documented runbook section"
        );
    }

    #[test]
    fn audit_op_values_are_documented() {
        let section = documented_subsection("#### `audit_log.op`", "**Table:** `audit_log`");

        fn value(op: AuditOp) -> &'static str {
            match op {
                AuditOp::SecretDepositKeyCreate => AuditOp::SecretDepositKeyCreate.as_str(),
                AuditOp::FleetKeyCreate => AuditOp::FleetKeyCreate.as_str(),
                AuditOp::FleetEpochMint => AuditOp::FleetEpochMint.as_str(),
                AuditOp::FleetEpochCommit => AuditOp::FleetEpochCommit.as_str(),
                AuditOp::FleetEpochDiscard => AuditOp::FleetEpochDiscard.as_str(),
                AuditOp::FleetEpochImport => AuditOp::FleetEpochImport.as_str(),
                AuditOp::FleetEpochWrapFor => AuditOp::FleetEpochWrapFor.as_str(),
                AuditOp::FleetDesktopKeyRegister => AuditOp::FleetDesktopKeyRegister.as_str(),
                AuditOp::FleetDesktopKeyReplace => AuditOp::FleetDesktopKeyReplace.as_str(),
                AuditOp::FleetDesktopKeyRemove => AuditOp::FleetDesktopKeyRemove.as_str(),
                AuditOp::FleetComputerRemoved => AuditOp::FleetComputerRemoved.as_str(),
                AuditOp::FleetComputerReturned => AuditOp::FleetComputerReturned.as_str(),
                AuditOp::ApproverKeyCreate => AuditOp::ApproverKeyCreate.as_str(),
                AuditOp::ApproverKeySign => AuditOp::ApproverKeySign.as_str(),
                AuditOp::ApproverKeyDelete => AuditOp::ApproverKeyDelete.as_str(),
                AuditOp::ApproverTapKeyCreate => AuditOp::ApproverTapKeyCreate.as_str(),
                AuditOp::ApproverTapKeyDelete => AuditOp::ApproverTapKeyDelete.as_str(),
                AuditOp::ApproverTapSigned => AuditOp::ApproverTapSigned.as_str(),
                AuditOp::FleetRemoval => AuditOp::FleetRemoval.as_str(),
                AuditOp::FleetRemovalEnded => AuditOp::FleetRemovalEnded.as_str(),
                AuditOp::FleetNameCurrent => AuditOp::FleetNameCurrent.as_str(),
                AuditOp::FleetAdopt => AuditOp::FleetAdopt.as_str(),
                AuditOp::FleetDrop => AuditOp::FleetDrop.as_str(),
                AuditOp::SecretPhoneGateSet => AuditOp::SecretPhoneGateSet.as_str(),
                AuditOp::SecretMultiHostSet => AuditOp::SecretMultiHostSet.as_str(),
                AuditOp::SecretBasicAuthSet => AuditOp::SecretBasicAuthSet.as_str(),
                AuditOp::SecretLocalProgramsSet => AuditOp::SecretLocalProgramsSet.as_str(),
                AuditOp::SecretDevDesktopApprovalsSet => {
                    AuditOp::SecretDevDesktopApprovalsSet.as_str()
                }
                AuditOp::SecretDesktopConfirmSet => AuditOp::SecretDesktopConfirmSet.as_str(),
                AuditOp::SshKeyAgentAllow => AuditOp::SshKeyAgentAllow.as_str(),
                AuditOp::SshKeyAgentDeny => AuditOp::SshKeyAgentDeny.as_str(),
                AuditOp::SecretHomeSet => AuditOp::SecretHomeSet.as_str(),
                AuditOp::SecretPhoneRegister => AuditOp::SecretPhoneRegister.as_str(),
                AuditOp::SecretPhoneReplace => AuditOp::SecretPhoneReplace.as_str(),
                AuditOp::SecretStore => AuditOp::SecretStore.as_str(),
                AuditOp::SecretGrantCreate => AuditOp::SecretGrantCreate.as_str(),
                AuditOp::SecretDelete => AuditOp::SecretDelete.as_str(),
                AuditOp::SecretGrantRevoke => AuditOp::SecretGrantRevoke.as_str(),
                AuditOp::SecretGrantExpire => AuditOp::SecretGrantExpire.as_str(),
                AuditOp::SecretFirstRelease => AuditOp::SecretFirstRelease.as_str(),
                AuditOp::SecretLocalRelease => AuditOp::SecretLocalRelease.as_str(),
                AuditOp::SecretSshSign => AuditOp::SecretSshSign.as_str(),
                AuditOp::SecretQuarantine => AuditOp::SecretQuarantine.as_str(),
                AuditOp::SecretPermissionSwitch => AuditOp::SecretPermissionSwitch.as_str(),

                AuditOp::GhManifestPropose => AuditOp::GhManifestPropose.as_str(),
                AuditOp::GhManifestProposalState => AuditOp::GhManifestProposalState.as_str(),
                AuditOp::GhManifestSign => AuditOp::GhManifestSign.as_str(),
                AuditOp::GhManifestStore => AuditOp::GhManifestStore.as_str(),
                AuditOp::AgentPolicySign => AuditOp::AgentPolicySign.as_str(),
                AuditOp::AgentPolicyStore => AuditOp::AgentPolicyStore.as_str(),
                AuditOp::AgentPolicySwitch => AuditOp::AgentPolicySwitch.as_str(),
                AuditOp::GhBindingChange => AuditOp::GhBindingChange.as_str(),
                AuditOp::BrokerActionRequest => AuditOp::BrokerActionRequest.as_str(),
                AuditOp::BrokerActionApprove => AuditOp::BrokerActionApprove.as_str(),
                AuditOp::BrokerActionWithdraw => AuditOp::BrokerActionWithdraw.as_str(),
                AuditOp::BrokerActionIssue => AuditOp::BrokerActionIssue.as_str(),
                AuditOp::GhManifestActivation => AuditOp::GhManifestActivation.as_str(),
                AuditOp::GhManifestRetire => AuditOp::GhManifestRetire.as_str(),
                AuditOp::GhManifestOneTapSet => AuditOp::GhManifestOneTapSet.as_str(),
                AuditOp::GitHubAppRelaySlotOpen => AuditOp::GitHubAppRelaySlotOpen.as_str(),
                AuditOp::InstallationToken => AuditOp::InstallationToken.as_str(),
                AuditOp::GitHubAppCreateComplete => AuditOp::GitHubAppCreateComplete.as_str(),
                AuditOp::GitHubAppInstalled => AuditOp::GitHubAppInstalled.as_str(),
                AuditOp::GitHubAppRelayRetry => AuditOp::GitHubAppRelayRetry.as_str(),
                AuditOp::AccountBackupEnableToken => AuditOp::AccountBackupEnableToken.as_str(),
                AuditOp::GitHubAppWebhookRotate => AuditOp::GitHubAppWebhookRotate.as_str(),
                AuditOp::GitHubAppOwnerRecord => AuditOp::GitHubAppOwnerRecord.as_str(),
                AuditOp::AgentMoveIn => AuditOp::AgentMoveIn.as_str(),
                AuditOp::AgentMoveOut => AuditOp::AgentMoveOut.as_str(),

                AuditOp::DepositCookieCreate => AuditOp::DepositCookieCreate.as_str(),
                AuditOp::DepositCookieReplace => AuditOp::DepositCookieReplace.as_str(),
                AuditOp::ModuleSecretCreate => AuditOp::ModuleSecretCreate.as_str(),
                AuditOp::ModuleSecretReplace => AuditOp::ModuleSecretReplace.as_str(),
                AuditOp::ModuleSecretDelete => AuditOp::ModuleSecretDelete.as_str(),
                AuditOp::ModuleSecretMove => AuditOp::ModuleSecretMove.as_str(),
                AuditOp::Put => AuditOp::Put.as_str(),
                AuditOp::Import => AuditOp::Import.as_str(),
                AuditOp::Login => AuditOp::Login.as_str(),
                AuditOp::Overwrite => AuditOp::Overwrite.as_str(),
                AuditOp::SetIdentity => AuditOp::SetIdentity.as_str(),
                AuditOp::Invalidate => AuditOp::Invalidate.as_str(),
                AuditOp::RotateMasterKey => AuditOp::RotateMasterKey.as_str(),
                AuditOp::RecoveryKeyCreated => AuditOp::RecoveryKeyCreated.as_str(),
                AuditOp::RecoveryKeyReplaced => AuditOp::RecoveryKeyReplaced.as_str(),
                AuditOp::RecoveryKeyChangeDiscarded => AuditOp::RecoveryKeyChangeDiscarded.as_str(),
                AuditOp::RecoveryKeyExported => AuditOp::RecoveryKeyExported.as_str(),
                AuditOp::RecoveryKeyPasskeyExported => AuditOp::RecoveryKeyPasskeyExported.as_str(),
                AuditOp::RecoveryKeyImported => AuditOp::RecoveryKeyImported.as_str(),
                AuditOp::RecoveryUsed => AuditOp::RecoveryUsed.as_str(),
                AuditOp::RecoveryDerivedKeyServed => AuditOp::RecoveryDerivedKeyServed.as_str(),
                AuditOp::RefreshCommit => AuditOp::RefreshCommit.as_str(),
                AuditOp::TokenKeyMint => AuditOp::TokenKeyMint.as_str(),
                AuditOp::SyncApply => AuditOp::SyncApply.as_str(),
                AuditOp::SyncRepair => AuditOp::SyncRepair.as_str(),
                AuditOp::SyncReplaced => AuditOp::SyncReplaced.as_str(),
                AuditOp::SyncHandoverStale => AuditOp::SyncHandoverStale.as_str(),
                AuditOp::SyncResolve => AuditOp::SyncResolve.as_str(),
                AuditOp::SyncClearCondition => AuditOp::SyncClearCondition.as_str(),
                AuditOp::FlowGrantBind => AuditOp::FlowGrantBind.as_str(),
                AuditOp::FlowPinsCarried => AuditOp::FlowPinsCarried.as_str(),
                AuditOp::ReportAuthFailure => AuditOp::ReportAuthFailure.as_str(),
                AuditOp::ReportCondition => AuditOp::ReportCondition.as_str(),
                AuditOp::ClearCondition => AuditOp::ClearCondition.as_str(),
                AuditOp::Remove => AuditOp::Remove.as_str(),
                AuditOp::Reactivate => AuditOp::Reactivate.as_str(),
                AuditOp::MintHandle => AuditOp::MintHandle.as_str(),
                AuditOp::RevokeHandle => AuditOp::RevokeHandle.as_str(),
                AuditOp::FetchAnomaly => AuditOp::FetchAnomaly.as_str(),
                AuditOp::Sign => AuditOp::Sign.as_str(),
                AuditOp::Seal => AuditOp::Seal.as_str(),
                AuditOp::GrantCreate => AuditOp::GrantCreate.as_str(),
                AuditOp::GrantRevoke => AuditOp::GrantRevoke.as_str(),
                AuditOp::AccessRequest => AuditOp::AccessRequest.as_str(),
                AuditOp::AccessApproval => AuditOp::AccessApproval.as_str(),
                AuditOp::DeclarationSeen => AuditOp::DeclarationSeen.as_str(),
                AuditOp::SettingsRefsSeen => AuditOp::SettingsRefsSeen.as_str(),
                AuditOp::SetCategory => AuditOp::SetCategory.as_str(),
                AuditOp::SetProviders => AuditOp::SetProviders.as_str(),
                AuditOp::GatewayCreate => AuditOp::GatewayCreate.as_str(),
                AuditOp::ProviderSet => AuditOp::ProviderSet.as_str(),
                AuditOp::ProviderRemove => AuditOp::ProviderRemove.as_str(),
                AuditOp::SetPlan => AuditOp::SetPlan.as_str(),
                AuditOp::SetChargeBasis => AuditOp::SetChargeBasis.as_str(),
                AuditOp::SetThisComputerOnly => AuditOp::SetThisComputerOnly.as_str(),
                AuditOp::DetectedPlan => AuditOp::DetectedPlan.as_str(),
                AuditOp::LearnOrg => AuditOp::LearnOrg.as_str(),
                AuditOp::EnrollApprove => AuditOp::EnrollApprove.as_str(),
                AuditOp::EnrollLabel => AuditOp::EnrollLabel.as_str(),
                AuditOp::EnrollDeny => AuditOp::EnrollDeny.as_str(),
                AuditOp::EnrollRevoke => AuditOp::EnrollRevoke.as_str(),
                AuditOp::EnrollRotate => AuditOp::EnrollRotate.as_str(),
                AuditOp::EnrollReissue => AuditOp::EnrollReissue.as_str(),
                AuditOp::CategoryMigrate => AuditOp::CategoryMigrate.as_str(),
                AuditOp::Approval => AuditOp::Approval.as_str(),
                AuditOp::RemoteIssue => AuditOp::RemoteIssue.as_str(),
                AuditOp::TransferOut => AuditOp::TransferOut.as_str(),
                AuditOp::TransferIn => AuditOp::TransferIn.as_str(),
                AuditOp::TransferReject => AuditOp::TransferReject.as_str(),
                AuditOp::MemberGrantCreate => AuditOp::MemberGrantCreate.as_str(),
                AuditOp::MemberGrantRevoke => AuditOp::MemberGrantRevoke.as_str(),
                AuditOp::RemoteAdd => AuditOp::RemoteAdd.as_str(),
                AuditOp::RemoteUpdate => AuditOp::RemoteUpdate.as_str(),
                AuditOp::RemoteRemove => AuditOp::RemoteRemove.as_str(),
                AuditOp::FederationGateSet => AuditOp::FederationGateSet.as_str(),
                AuditOp::FederationSelfSet => AuditOp::FederationSelfSet.as_str(),
                AuditOp::LoginSharingSet => AuditOp::LoginSharingSet.as_str(),
            }
        }

        assert_documented(section, "audit_log.op", value(AuditOp::Put));
        assert_documented(
            section,
            "audit_log.op",
            value(AuditOp::AccountBackupEnableToken),
        );
        for op in [
            AuditOp::FleetKeyCreate,
            AuditOp::FleetEpochMint,
            AuditOp::FleetEpochCommit,
            AuditOp::FleetEpochDiscard,
            AuditOp::FleetEpochImport,
            AuditOp::FleetEpochWrapFor,
            AuditOp::FleetRemoval,
            AuditOp::FleetRemovalEnded,
            AuditOp::FleetNameCurrent,
            AuditOp::FleetAdopt,
            AuditOp::FleetDrop,
            AuditOp::FleetDesktopKeyRegister,
            AuditOp::FleetDesktopKeyReplace,
            AuditOp::FleetDesktopKeyRemove,
            AuditOp::FleetComputerRemoved,
            AuditOp::FleetComputerReturned,
            AuditOp::ApproverKeyCreate,
            AuditOp::ApproverKeySign,
            AuditOp::ApproverKeyDelete,
            AuditOp::ApproverTapKeyCreate,
            AuditOp::ApproverTapKeyDelete,
            AuditOp::ApproverTapSigned,
        ] {
            assert_documented(section, "audit_log.op", value(op));
        }
        assert_documented(
            section,
            "audit_log.op",
            value(AuditOp::SecretDevDesktopApprovalsSet),
        );
        assert_documented(section, "audit_log.op", value(AuditOp::SecretLocalRelease));
        assert_documented(section, "audit_log.op", value(AuditOp::SecretSshSign));
        assert_documented(section, "audit_log.op", value(AuditOp::Import));
        assert_documented(section, "audit_log.op", value(AuditOp::Login));
        assert_documented(section, "audit_log.op", value(AuditOp::Overwrite));
        assert_documented(section, "audit_log.op", value(AuditOp::SetIdentity));
        assert_documented(section, "audit_log.op", value(AuditOp::SetPlan));
        assert_documented(section, "audit_log.op", value(AuditOp::SetChargeBasis));
        assert_documented(section, "audit_log.op", value(AuditOp::SetThisComputerOnly));
        assert_documented(section, "audit_log.op", value(AuditOp::LearnOrg));
        assert_documented(section, "audit_log.op", value(AuditOp::Invalidate));
        assert_documented(section, "audit_log.op", value(AuditOp::RotateMasterKey));
        assert_documented(section, "audit_log.op", value(AuditOp::RefreshCommit));
        assert_documented(section, "audit_log.op", value(AuditOp::ReportAuthFailure));
        assert_documented(section, "audit_log.op", value(AuditOp::ReportCondition));
        assert_documented(section, "audit_log.op", value(AuditOp::ClearCondition));
        assert_documented(section, "audit_log.op", value(AuditOp::SyncResolve));
        assert_documented(section, "audit_log.op", value(AuditOp::SyncClearCondition));
        assert_documented(section, "audit_log.op", value(AuditOp::Remove));
        assert_documented(section, "audit_log.op", value(AuditOp::Reactivate));
        assert_documented(section, "audit_log.op", value(AuditOp::MintHandle));
        assert_documented(section, "audit_log.op", value(AuditOp::RevokeHandle));
        assert_documented(section, "audit_log.op", value(AuditOp::FetchAnomaly));
        assert!(
            WIRE_CONTRACT.contains("`audit_log.op = sign`"),
            "the opt-in signing audit op must be documented in the wire contract"
        );
        assert_documented(section, "audit_log.op", value(AuditOp::GrantCreate));
        assert_documented(section, "audit_log.op", value(AuditOp::GrantRevoke));
        assert_documented(section, "audit_log.op", value(AuditOp::DeclarationSeen));
        assert_documented(section, "audit_log.op", value(AuditOp::SettingsRefsSeen));
        assert!(
            WIRE_CONTRACT.contains(value(AuditOp::SetCategory)),
            "the new category audit op must be documented in the slice wire contract"
        );
        assert!(
            WIRE_CONTRACT.contains(value(AuditOp::CategoryMigrate)),
            "the category migration audit op must be documented in the slice wire contract"
        );
        for op in [
            AuditOp::EnrollApprove,
            AuditOp::EnrollLabel,
            AuditOp::EnrollDeny,
            AuditOp::EnrollRevoke,
            AuditOp::EnrollRotate,
            AuditOp::EnrollReissue,
            AuditOp::CategoryMigrate,
        ] {
            assert_documented(section, "audit_log.op", value(op));
        }
        assert_documented(section, "audit_log.op", value(AuditOp::Approval));
        for op in [AuditOp::SshKeyAgentAllow, AuditOp::SshKeyAgentDeny] {
            assert_documented(section, "audit_log.op", value(op));
            assert!(WIRE_CONTRACT.contains(value(op)));
        }
        assert!(WIRE_CONTRACT.contains(value(AuditOp::SecretMultiHostSet)));
        assert!(WIRE_CONTRACT.contains(value(AuditOp::SecretBasicAuthSet)));
        assert_documented(section, "audit_log.op", value(AuditOp::SecretPhoneReplace));
        assert!(WIRE_CONTRACT.contains(value(AuditOp::SecretPhoneReplace)));
        assert!(WIRE_CONTRACT.contains(value(AuditOp::LoginSharingSet)));
        assert_documented(section, "audit_log.op", value(AuditOp::BrokerActionApprove));
        assert_documented(section, "audit_log.op", value(AuditOp::BrokerActionIssue));
        for op in [
            AuditOp::AgentPolicySwitch,
            AuditOp::BrokerActionWithdraw,
            AuditOp::SecretPermissionSwitch,
        ] {
            assert!(WIRE_CONTRACT.contains(&format!("| `{}` |", value(op))));
        }
        for op in [
            AuditOp::GhManifestPropose,
            AuditOp::GhManifestProposalState,
            AuditOp::GhManifestSign,
            AuditOp::GhManifestStore,
            AuditOp::AgentPolicySign,
            AuditOp::AgentPolicyStore,
            AuditOp::GhBindingChange,
            AuditOp::BrokerActionRequest,
            AuditOp::BrokerActionApprove,
            AuditOp::BrokerActionIssue,
            AuditOp::GhManifestActivation,
            AuditOp::GhManifestRetire,
            AuditOp::GhManifestOneTapSet,
        ] {
            assert!(WIRE_CONTRACT.contains(value(op)));
        }
        // Backticked, because "seal" alone also matches "sealed" elsewhere in the text.
        assert_documented(section, "audit_log.op", "`seal`");
        assert_eq!(value(AuditOp::Seal), "seal");
        assert!(
            WIRE_CONTRACT.contains("`audit_log.op = seal`"),
            "the per-seal audit op must be documented in the wire contract"
        );
    }

    #[test]
    fn alarm_reason_values_are_documented() {
        let section = documented_subsection("#### `audit_log.alarm`", "**Table:** `audit_log`");

        fn value(reason: AlarmReason) -> &'static str {
            match reason {
                AlarmReason::OverwriteWithoutCas => AlarmReason::OverwriteWithoutCas.as_str(),
                AlarmReason::FetchRateAnomaly => AlarmReason::FetchRateAnomaly.as_str(),
                AlarmReason::AdminWrite => AlarmReason::AdminWrite.as_str(),
                AlarmReason::ReconcileHashMismatch => AlarmReason::ReconcileHashMismatch.as_str(),
            }
        }

        assert_documented(
            section,
            "audit_log.alarm",
            value(AlarmReason::OverwriteWithoutCas),
        );
        assert_documented(
            section,
            "audit_log.alarm",
            value(AlarmReason::FetchRateAnomaly),
        );
        assert_documented(section, "audit_log.alarm", value(AlarmReason::AdminWrite));
        assert_documented(
            section,
            "audit_log.alarm",
            value(AlarmReason::ReconcileHashMismatch),
        );
    }

    #[test]
    fn auth_event_kind_values_are_documented() {
        let section = documented_subsection("#### `auth_events.kind`", "**Table:** `auth_events`");
        for kind in AuthEventKind::ALL {
            assert_documented(section, "auth_events.kind", kind.as_str());
        }
    }

    #[test]
    fn reporter_source_rejects_unrecognised_wire_values() {
        assert_eq!(
            ReporterSource::from_wire(&"a".repeat(40)),
            ReporterSource::Unrecognised
        );
    }

    #[test]
    fn reporter_source_values_are_documented() {
        let section = documented_subsection(
            "#### `auth_events.reporter_source`",
            "**Table:** `auth_events`",
        );

        fn value(source: ReporterSource) -> &'static str {
            match source {
                ReporterSource::Direct => ReporterSource::Direct.as_str(),
                ReporterSource::RelayStatusField => ReporterSource::RelayStatusField.as_str(),
                ReporterSource::RelayMessageParse => ReporterSource::RelayMessageParse.as_str(),
                ReporterSource::Unrecognised => ReporterSource::Unrecognised.as_str(),
            }
        }

        for source in [
            ReporterSource::Direct,
            ReporterSource::RelayStatusField,
            ReporterSource::RelayMessageParse,
            ReporterSource::Unrecognised,
        ] {
            assert_documented(section, "auth_events.reporter_source", value(source));
        }
    }
}
