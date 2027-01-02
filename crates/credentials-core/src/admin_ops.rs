//! The shared admin-op wire contract: the exact op-body shapes the CLI/app signs
//! and the module verifies+executes.
//!
//! Both sides use THESE types, so the bytes the caller MACs are byte-identical to
//! what the module parses (the caller serializes an `AdminOpBody`, MACs those exact
//! bytes, and sends them verbatim; the module verifies those bytes, then decodes
//! them back into an `AdminOpBody`). Keeping the contract in one place is why the
//! transcript's op-body binding cannot silently drift between the two binaries — a
//! field rename breaks both at compile time, not at runtime.
//!
//! The body is treated as OPAQUE bytes during authentication (parse-after-verify);
//! these types are only used to BUILD the bytes (caller) and to INTERPRET them
//! (module) once the MAC has proven possession.

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::account_approval;
pub use crate::account_approval::AccountApprovalPlan;
use crate::admin_approval::{ApprovalContext, ApprovalGuard};
use crate::admin_widening::WideningClass;
use crate::audit::AuditRecord;
use crate::audit::{AuditCtx, AuditOp};
use crate::charge_basis::{ChargeAllowance, ChargeBasis};
use crate::federation::{MemberGrantOperation, MemberGrantSelector};
use crate::record::{CredentialKind, RecordIdentity, VaultRecord};
use crate::store::module_secrets::{validate_module_secret_name, ModuleSecretOwner};
use crate::store::{
    mint_handle, EncryptedStore, GrantOperation, ReadGrant, RecordMeta, SelectorKind,
    SetCategoryMode, SetProvidersMode, StoreOpError,
};
use crate::store::{IncarnationFence, ShownRevokeRequest};

#[path = "admin_secret_put.rs"]
mod secret_put;
pub use secret_put::SecretPutBody;

#[cfg(test)]
#[path = "admin_program_secret_put_tests.rs"]
mod program_secret_put_tests;

/// The admin-op schema version. Bumped only on a breaking op-body change; the
/// module refuses any other version rather than best-effort parsing it.
pub const ADMIN_OP_SCHEMA_V1: u32 = 1;
pub const ADMIN_OP_SCHEMA_V2: u32 = 2;
pub const ADMIN_OP_SCHEMA_V3: u32 = 3;
pub const ADMIN_OP_SCHEMA_V4: u32 = 4;
pub const INVALID_CHARGE_ALLOWANCE: &str = "invalid_params: The allowance is invalid or not permitted for this charge basis and operation version.";

/// Operator signing is for short machine-authentication transcripts, not artifacts.
/// Keep the decoded limit below the unchanged admin-envelope limit online.
pub const MAX_OPERATOR_SIGN_PAYLOAD: usize = 64 * 1024;

// Preserve explicit null on extended fields: presence affects schema admission and
// validation. Only omission is absent; legacy Option fields still accept null.
fn present_scope_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

fn present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn present_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

// Serde does not support deny_unknown_fields on individual variants. Decode the
// selected recovery variant's fields as a strict struct without changing legacy ops.
fn recovery_key_create_prepare_fields<'de, D>(deserializer: D) -> Result<(u32, bool), D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        v: u32,
        replace: bool,
    }
    let Fields { v, replace } = Fields::deserialize(deserializer)?;
    Ok((v, replace))
}

fn recovery_password_file_create_fields<'de, D>(
    deserializer: D,
) -> Result<(u32, String, Option<String>), D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        v: u32,
        password: String,
        #[serde(default, deserialize_with = "present_string")]
        create_request_id: Option<String>,
    }
    let Fields {
        v,
        password,
        create_request_id,
    } = Fields::deserialize(deserializer)?;
    Ok((v, password, create_request_id))
}

fn recovery_key_create_confirm_fields<'de, D>(
    deserializer: D,
) -> Result<(u32, String, String), D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        v: u32,
        request_id: String,
        recovery_key_id: String,
    }
    let Fields {
        v,
        request_id,
        recovery_key_id,
    } = Fields::deserialize(deserializer)?;
    Ok((v, request_id, recovery_key_id))
}

/// A plain ID and an exact remote reference are different requests, not fallbacks.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum SecretRevokeGrantRequest {
    Plain { grant_id: String },
    Shown { shown: ShownRevokeRequest },
}

fn secret_revoke_grant_fields<'de, D>(de: D) -> Result<(u32, SecretRevokeGrantRequest), D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{value::MapAccessDeserializer, Error, MapAccess, Visitor};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        v: u32,
        #[serde(default, deserialize_with = "present_string")]
        grant_id: Option<String>,
        #[serde(default, deserialize_with = "present_shown")]
        shown: Option<ShownRevokeRequest>,
    }

    fn present_shown<'de, D: serde::Deserializer<'de>>(
        de: D,
    ) -> Result<Option<ShownRevokeRequest>, D::Error> {
        ShownRevokeRequest::deserialize(de).map(Some)
    }

    struct Object;
    impl<'de> Visitor<'de> for Object {
        type Value = (u32, SecretRevokeGrantRequest);

        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("a grant revoke object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            let Fields { v, grant_id, shown } =
                Fields::deserialize(MapAccessDeserializer::new(map))?;
            let request = match (grant_id, shown) {
                (Some(grant_id), None) => SecretRevokeGrantRequest::Plain { grant_id },
                (None, Some(shown)) if shown.is_valid() => {
                    SecretRevokeGrantRequest::Shown { shown }
                }
                (None, Some(_)) => return Err(A::Error::custom("invalid shown grant reference")),
                _ => {
                    return Err(A::Error::custom(
                        "expected exactly one of grant_id and shown",
                    ))
                }
            };
            Ok((v, request))
        }
    }
    de.deserialize_map(Object)
}

/// The body of `admin.secret_switch_dry_run` and `admin.secret_switch_start`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSwitchArgs {
    pub v: u32,
    /// The installed app readers the operator confirmed, by reader id. The running vault
    /// refuses an id it does not list with `invalid_params`.
    pub confirmed_readers: Vec<String>,
}

/// The body of `admin.secret_switch_status`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSwitchStatusArgs {
    pub v: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretEditArgs {
    pub v: u32,
    pub edit_id: String,
    pub name: String,
    pub incarnation: String,
    pub revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    pub scope: Option<serde_json::Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub material_b64url: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::store::present_sync_items"
    )]
    pub items: Option<Vec<crate::store::SyncResolveCandidate>>,
}

impl SecretEditArgs {
    pub fn edit(&self) -> crate::store::SecretEdit<'_> {
        crate::store::SecretEdit {
            edit_id: &self.edit_id,
            name: &self.name,
            incarnation: &self.incarnation,
            revision: self.revision,
            scope: self.scope.as_ref(),
            material_b64url: self.material_b64url.as_deref(),
            items: self.items.as_deref(),
        }
    }
}

impl Drop for SecretEditArgs {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.material_b64url.zeroize();
    }
}

/// Authenticated parameters of `recovery.transfer_status`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransferStatusArgs {
    pub v: u32,
    #[serde(
        default,
        deserialize_with = "present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub request_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub start_id: Option<String>,
}

/// Authenticated parameters of `recovery.transfer_cancel`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransferCancelArgs {
    pub v: u32,
    pub request_id: String,
}

/// Authenticated parameters of `recovery.transfer_start`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransferStartArgs {
    pub v: u32,
    pub from: String,
    pub expect_id: String,
    pub replace: bool,
    pub start_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayKeyAction {
    Ensure,
    Replace,
    Status,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayKeyArgs {
    pub v: u32,
    pub source: crate::store::RelaySource,
    pub action: RelayKeyAction,
}

/// One authenticated admin operation. `#[serde(tag = "op")]` so the discriminator
/// is an `op` string inside the same object the transcript covers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum AdminOpBody {
    #[serde(rename = "admin.provider_set")]
    ProviderSet {
        v: u32,
        service: String,
        categories: Vec<String>,
        provider_ids: Vec<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_scope_value"
        )]
        hosts: Option<serde_json::Value>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_scope_value"
        )]
        auth_header: Option<serde_json::Value>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_scope_value"
        )]
        auth_scheme: Option<serde_json::Value>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_scope_value"
        )]
        fusiform_provider_id: Option<serde_json::Value>,
    },
    #[serde(rename = "admin.provider_remove")]
    ProviderRemove { v: u32, service: String },
    /// Sign with an explicitly opted-in key, after committing signature history.
    #[serde(rename = "admin.operator_sign")]
    OperatorSign {
        v: u32,
        id: String,
        payload_b64: String,
    },
    #[serde(rename = "admin.signing_public_key")]
    SigningPublicKey { v: u32, id: String },
    #[serde(rename = "admin.ssh_key_agent_allow")]
    SshKeyAgentAllow {
        v: u32,
        id: String,
        targets: Vec<crate::record::AgentSshTarget>,
    },
    #[serde(rename = "admin.ssh_key_agent_deny")]
    SshKeyAgentDeny { v: u32, id: String },
    #[serde(rename = "admin.policy_root_show")]
    PolicyRootShow { v: u32 },
    #[serde(rename = "admin.github_app_manifest_prepare")]
    GitHubAppManifestPrepare { v: u32, agent: String },
    #[serde(rename = "admin.github_app_install_check")]
    GitHubAppInstallCheck { v: u32, agent: String },
    #[serde(rename = "admin.github_app_relay_slot_open")]
    GitHubAppRelaySlotOpen { v: u32 },
    #[serde(rename = "admin.relay_key")]
    RelayKey(RelayKeyArgs),
    /// Ask the person before anything is made at GitHub. The completion then carries the
    /// approval's id instead of asking after the App exists.
    #[serde(rename = "admin.github_app_create_approve")]
    GitHubAppCreateApprove { v: u32, agent: String },
    #[serde(rename = "admin.github_app_create_complete")]
    GitHubAppCreateComplete {
        v: u32,
        code: String,
        agent: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slot: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_id: Option<String>,
    },
    #[serde(rename = "admin.github_app_relay_retry")]
    GitHubAppRelayRetry { v: u32, slug: String },
    #[serde(rename = "admin.github_app_webhook_rotate")]
    GitHubAppWebhookRotate { v: u32, slug: String },
    #[serde(rename = "recovery.passkey_phone_request")]
    RecoveryPasskeyPhoneRequest { v: u32 },
    #[serde(rename = "recovery.passkey_phone_status")]
    RecoveryPasskeyPhoneStatus { v: u32, request_id: String },
    #[serde(rename = "recovery.key_create_prepare")]
    #[serde(deserialize_with = "recovery_key_create_prepare_fields")]
    RecoveryKeyCreatePrepare { v: u32, replace: bool },
    #[serde(rename = "recovery.password_file_create")]
    #[serde(deserialize_with = "recovery_password_file_create_fields")]
    RecoveryPasswordFileCreate {
        v: u32,
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        create_request_id: Option<String>,
    },
    #[serde(rename = "recovery.key_create_confirm")]
    #[serde(deserialize_with = "recovery_key_create_confirm_fields")]
    RecoveryKeyCreateConfirm {
        v: u32,
        request_id: String,
        recovery_key_id: String,
    },
    #[serde(rename = "recovery.transfer_status")]
    RecoveryTransferStatus(RecoveryTransferStatusArgs),
    #[serde(rename = "recovery.transfer_cancel")]
    RecoveryTransferCancel(RecoveryTransferCancelArgs),
    #[serde(rename = "recovery.transfer_start")]
    RecoveryTransferStart(RecoveryTransferStartArgs),
    #[serde(rename = "admin.secret_switch_dry_run")]
    SecretSwitchDryRun(SecretSwitchArgs),
    #[serde(rename = "admin.secret_switch_status")]
    SecretSwitchStatus(SecretSwitchStatusArgs),
    #[serde(rename = "admin.secret_switch_start")]
    SecretSwitchStart(SecretSwitchArgs),
    #[serde(rename = "admin.store")]
    Store {
        v: u32,
        id: String,
        // Boxed to keep the enum variants' sizes comparable (a VaultRecord carries
        // token strings); serde flattens the box transparently.
        record: Box<VaultRecord>,
        audit_op: AdminAuditOp,
        mode: StoreMode,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_bool"
        )]
        this_computer_only: Option<bool>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    /// An older vault must refuse the choice rather than silently using its defaults.
    #[serde(rename = "admin.store_with_media_choice")]
    StoreWithMediaChoice {
        v: u32,
        id: String,
        record: Box<VaultRecord>,
        audit_op: AdminAuditOp,
        mode: StoreMode,
        media: bool,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_bool"
        )]
        this_computer_only: Option<bool>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    /// Use a separate discriminator so an older daemon cannot silently use defaults.
    #[serde(rename = "admin.store_with_categories")]
    StoreWithCategories {
        v: u32,
        id: String,
        record: Box<VaultRecord>,
        categories: Vec<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_bool"
        )]
        this_computer_only: Option<bool>,
    },
    /// A separate discriminator prevents an older daemon storing a plain API key.
    #[serde(rename = "admin.gateway_create")]
    GatewayCreate {
        v: u32,
        id: String,
        record: Box<VaultRecord>,
        audit_op: AdminAuditOp,
        base_url: String,
        auth_header: String,
        auth_scheme: String,
        headers: Vec<crate::gateway::GatewayHeader>,
        provider_ids: Vec<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_bool"
        )]
        this_computer_only: Option<bool>,
    },
    /// Identity-aware replacement has its own op discriminator so a daemon that predates
    /// sticky identity rejects it instead of silently treating it as a legacy replace.
    #[serde(rename = "admin.store_with_identity_policy")]
    StoreWithIdentityPolicy {
        v: u32,
        id: String,
        record: Box<VaultRecord>,
        audit_op: AdminAuditOp,
        clear_identity: bool,
        /// Sent as `true` by an MCP sign-in that asked for more access: refuse the
        /// replacement if it lacks a scope that the stored sign-in was granted. A vault
        /// that doesn't know this member has recorded no grant that could be lost.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_bool"
        )]
        keep_granted_scopes: Option<bool>,
        /// Sent as `true` when a person said that this sign-in's account may replace a
        /// different saved one. Without it, a sign-in to another account is refused.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_bool"
        )]
        replace_account: Option<bool>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    /// Update only the non-secret identity attached to an existing record. The store
    /// re-seals the unchanged credential material and keeps its lifecycle state.
    #[serde(rename = "admin.set_identity")]
    SetIdentity {
        v: u32,
        id: String,
        identity: RecordIdentity,
    },
    #[serde(rename = "admin.invalidate")]
    Invalidate { v: u32, id: String },
    /// Reversibly stop serving a credential because an operator intentionally retired
    /// it. This is the only admin operation that writes `retired`; all discovery paths
    /// continue to use `needs_reauth` or `corrupt`.
    #[serde(rename = "admin.logout")]
    Logout { v: u32, id: String },
    /// Clear `needs_reauth` or `retired` back to active WITHOUT replacing the stored material: the
    /// operator asserting the credential was marked dead in error.
    ///
    /// The counterpart to `Invalidate`, and NOT a substitute for `Store` -- it changes
    /// no secret, only a verdict about one. Exists because a mistaken consumer report
    /// could otherwise strand material the vault holds intact: a GitHub App key is
    /// shredded after deposit by custody rule, so there is no copy to re-put and no
    /// login flow to re-mint, and recovering would need a browser ceremony.
    #[serde(rename = "admin.reactivate")]
    Reactivate { v: u32, id: String },
    /// PERMANENT removal: delete the credential row, its intent, and its handles
    /// (audited; the chain keeps the history). `logout` (invalidate) is the
    /// reversible sibling — remove is for retiring an account or cleaning up a
    /// mistaken id.
    #[serde(rename = "admin.remove")]
    Remove {
        v: u32,
        id: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    #[serde(rename = "admin.mint_handle")]
    MintHandle { v: u32, id: String },
    #[serde(rename = "admin.revoke_handle")]
    RevokeHandle { v: u32, handle: String },
    // A distinct tag makes older daemons refuse rather than reinterpret a hash as a bearer.
    #[serde(rename = "admin.revoke_handle_by_hash")]
    RevokeHandleByHash { v: u32, handle_hash: String },
    #[serde(rename = "admin.revoke_all_handles")]
    RevokeAllHandles { v: u32, id: String },
    /// Grant a reserved module principal one literal-prefix credential operation.
    #[serde(rename = "admin.grant_create")]
    GrantCreate {
        v: u32,
        principal_id: String,
        credential_prefix: String,
        operation: GrantOperation,
    },
    /// Revoke a reserved module principal literal-prefix credential operation grant.
    #[serde(rename = "admin.grant_revoke")]
    GrantRevoke {
        v: u32,
        principal_id: String,
        credential_prefix: String,
        operation: GrantOperation,
    },
    #[serde(rename = "admin.grant_create_v2")]
    GrantCreateV2 {
        v: u32,
        principal_kind: String,
        principal_id: String,
        selector_kind: SelectorKind,
        selector: String,
        operation: GrantOperation,
    },
    #[serde(rename = "admin.grant_revoke_v2")]
    GrantRevokeV2 {
        v: u32,
        principal_kind: String,
        principal_id: String,
        selector_kind: SelectorKind,
        selector: String,
        operation: GrantOperation,
    },
    /// Approve a pending enrollment request under the master key, optionally renaming it.
    ///
    /// GATE 2 IS THE WHOLE POINT OF THIS OP. Anything on the machine can PROPOSE an
    /// enrollment -- the request queue is reachable from the anonymous read plane by
    /// design, because a consumer has no identity yet. Only the master key can turn a
    /// proposal into a principal that grants can name. Without that asymmetry the
    /// ceremony would be self-service.
    ///
    /// Approval does NOT mint the token: the first successful poll does, against the
    /// request secret the proposer minted. So an operator approving a request cannot
    /// learn the token, and a squatter who proposed a name it does not hold cannot
    /// collect one even if an operator approves by mistake.
    #[serde(rename = "admin.enroll_approve")]
    EnrollApprove {
        v: u32,
        request_id: String,
        /// The name to admit. Usually the proposed one; an operator may correct it,
        /// because a name a stranger chose is a claim rather than a fact.
        final_name: String,
        /// Operator replacement for the proposed person-facing label.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::display_name::deserialize_optional_display_name"
        )]
        display_name: Option<String>,
        /// Explicitly allow the new consumer to inherit existing name-bound grants.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        keep_grants: bool,
        /// Apply only the permissions stored on the pending request, never caller-supplied grants.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        grant_requested: bool,
    },
    /// Set or clear the display name of a live, approved enrollment.
    #[serde(rename = "admin.enroll_label")]
    EnrollLabel {
        v: u32,
        name: String,
        display_name: Option<String>,
    },
    /// Deny a pending enrollment request.
    #[serde(rename = "admin.enroll_deny")]
    EnrollDeny { v: u32, request_id: String },
    /// Revoke a live enrollment and its grants in one transaction. Each removed grant
    /// gets the same audit row as an explicit revoke-grant, preserving its history
    /// without leaving reach for a different consumer later admitted under the name.
    #[serde(rename = "admin.enroll_revoke")]
    EnrollRevoke { v: u32, name: String },
    /// Mint a fresh token for a live enrollment, invalidating the previous one.
    ///
    /// The reply CARRIES THE TOKEN, which no other admin op does. That is unavoidable --
    /// an operator re-issuing on behalf of a consumer that lost its file has to deliver
    /// it somehow -- and it is why this op's result is the one place an admin reply holds
    /// bearer material. It must never be logged, and the generation bump is what makes
    /// the old token stop working rather than merely being superseded.
    #[serde(rename = "admin.enroll_reissue")]
    EnrollReissue { v: u32, name: String },
    #[serde(rename = "admin.set_category")]
    SetCategory {
        v: u32,
        credential_id: String,
        mode: SetCategoryMode,
        categories: Vec<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    /// Set, add to or remove from a credential's catalog provider ids. Non-secret
    /// operator metadata kept beside the record: the envelope is never opened, and the
    /// reply carries the resulting set in ascending byte order.
    #[serde(rename = "admin.set_providers")]
    SetProviders {
        v: u32,
        credential_id: String,
        mode: SetProvidersMode,
        provider_ids: Vec<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    /// Set or clear an operator-asserted subscription tier; pricing owns its vocabulary.
    #[serde(rename = "admin.set_plan")]
    SetPlan {
        v: u32,
        credential_id: String,
        plan_tier: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_scope_value"
        )]
        since_ms: Option<serde_json::Value>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    #[serde(rename = "admin.set_charge_basis")]
    SetChargeBasis {
        v: u32,
        credential_id: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_string"
        )]
        incarnation: Option<String>,
        #[serde(deserialize_with = "Option::deserialize")]
        charge_basis: Option<ChargeBasis>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_scope_value"
        )]
        allowance: Option<serde_json::Value>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    #[serde(rename = "admin.set_this_computer_only")]
    SetThisComputerOnly {
        v: u32,
        credential_id: String,
        this_computer_only: bool,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_string"
        )]
        incarnation: Option<String>,
        /// v2 only: the reviewed set when setting the mark deletes the name from the
        /// person's other computers.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    #[serde(rename = "admin.clear_condition")]
    ClearCondition { v: u32, credential_id: String },
    /// Drop the notice about a login that went with its computer. Unlike `admin.remove`, it
    /// never deletes a login, so it needs no question even if the login came back meanwhile.
    #[serde(rename = "admin.lost_login_drop")]
    LostLoginDrop { v: u32, credential_id: String },
    #[serde(rename = "admin.sync_resolve")]
    SyncResolve {
        v: u32,
        id: String,
        keep: String,
        #[serde(
            default,
            deserialize_with = "present_scope_value",
            skip_serializing_if = "Option::is_none"
        )]
        candidates: Option<serde_json::Value>,
    },
    #[serde(rename = "admin.sync_clear_condition")]
    SyncClearCondition {
        v: u32,
        peer: String,
        reason: String,
    },
    #[serde(rename = "admin.reclassify")]
    Reclassify { v: u32, force: bool },
    /// Record that a NAMED APPROVER approved a specific artifact, identified by the
    /// SHA-256 of its exact bytes, before a signing window is opened for it.
    ///
    /// Master-key-gated like every other admin op, and that is the point rather than
    /// uniformity: an approval a route caller could forge would prove nothing about who
    /// approved. The signing itself is NOT gated this way — `credential.sign` needs only
    /// a handle — so the gate is deliberately on the record of intent rather than on the
    /// act, which is the asymmetry the ceremony rests on.
    #[serde(rename = "admin.approval")]
    Approval {
        v: u32,
        /// The signing credential the window will open on, so the entry names WHICH key
        /// was approved for use and not merely that something was approved.
        credential_id: String,
        /// Lowercase hex SHA-256 of the exact artifact bytes. Never a rendering, never a
        /// canonicalized form: the verifier verifies received bytes, so the approver
        /// must approve those same bytes or the two meet at nothing.
        artifact_sha256: String,
        /// Who approved. Free text by design — the vault cannot authenticate a human,
        /// and pretending otherwise by constraining the field would imply a check that
        /// does not exist.
        approver: String,
    },
    /// An authenticated READ: the no-decrypt credential inventory + health summary.
    /// A read, but master-key-gated like every other admin op, because the full
    /// per-credential id/state list is not an anonymous enumeration surface (the
    /// anonymous read plane is capability-handle-scoped by design). Serves `ck creds
    /// status` against a RUNNING daemon.
    #[serde(rename = "admin.status")]
    Status { v: u32 },
    /// Advisory plan of an authenticated admin operation, without applying it.
    #[serde(rename = "admin.approval_preview")]
    ApprovalPreview { v: u32, body: Box<AdminOpBody> },
    /// Switch the federation member-mapping gate. While it is off, callosum's channel
    /// keeps the release-1 behaviour; while it is on, another member's vault reaching
    /// this one is mapped to its member id and only `callosum-self` keeps callosum's
    /// grants. Read live on every federation decision, so it takes effect at once.
    #[serde(rename = "admin.federation_gate_set")]
    FederationGateSet { v: u32, enabled: bool },
    #[serde(rename = "admin.secret_phone_gate_set")]
    SecretPhoneGateSet { v: u32, enabled: bool },
    #[serde(rename = "admin.secret_multi_host_set")]
    SecretMultiHostSet { v: u32, enabled: bool },
    #[serde(rename = "admin.secret_basic_auth_set")]
    SecretBasicAuthSet { v: u32, enabled: bool },
    #[serde(rename = "admin.secret_local_programs_set")]
    SecretLocalProgramsSet { v: u32, enabled: bool },
    #[serde(rename = "admin.secret_desktop_confirm_set")]
    SecretDesktopConfirmSet { v: u32, enabled: bool },
    /// `ck auth secret put`: create an agent secret from operator-supplied material.
    ///
    /// THE ONLY ADMIN OP THAT CARRIES SECRET MATERIAL INBOUND, shortly after
    /// `admin.enroll_reissue` became the only one that carries a bearer outbound. The
    /// same custody rule applies in both directions: the material must never reach a
    /// process argument (argv is world-readable on many systems and lands in shell
    /// history), a log line, a `Debug` rendering or an error, so the CLI reads it from a
    /// mode-0600 file or a prompt and this body transports it once, inside the bytes the
    /// admin MAC already covers. A caller that could rewrite those bytes could also
    /// rewrite `op`, so carrying material here adds no new trust boundary.
    ///
    /// An API key uses `host` (optional `path_prefix` and `port`) or `rules`, plus `location`;
    /// a login uses `origin` or `origins`. In v4 an API key instead uses
    /// `programs_only: true` and supplies no scope fields or location.
    #[serde(rename = "admin.secret_put")]
    SecretPut(SecretPutBody),
    #[serde(rename = "admin.secret_edit")]
    SecretEdit(SecretEditArgs),
    /// `ck auth secret this-computer-only`: keep an agent secret on this computer only,
    /// or let it sync again. Setting the mark deletes the secret from the person's other
    /// computers, with the same review and refusals as `admin.set_this_computer_only`
    /// v2 on a saved key.
    #[serde(rename = "admin.secret_set_this_computer_only")]
    SecretSetThisComputerOnly {
        v: u32,
        name: String,
        this_computer_only: bool,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_string"
        )]
        incarnation: Option<String>,
        /// The reviewed set when setting the mark deletes the secret elsewhere.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    /// `ck auth secret delete`: remove a secret, its grants and its pending requests.
    ///
    /// The operator delete is unsigned by design (unlike the phone's two-step signed
    /// delete): the admin MAC already proves the master key, which is the strongest
    /// authority this vault has, and requiring a phone ceremony to remove a secret the
    /// operator put in place would make `put` reversible only through a device the
    /// operator may no longer hold.
    #[serde(rename = "admin.secret_delete")]
    SecretDelete {
        v: u32,
        name: String,
        /// Delete the secret for a local program that belongs to this other computer, as a
        /// listing's `computer` names it, instead of this vault's own secret of the name.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_string"
        )]
        computer: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::store::present_sync_items"
        )]
        items: Option<Vec<crate::store::SyncResolveCandidate>>,
    },
    #[serde(rename = "admin.module_secret_list")]
    ModuleSecretList { v: u32, module: Option<String> },
    #[serde(rename = "admin.module_secret_delete")]
    ModuleSecretDelete {
        v: u32,
        module: String,
        name: String,
    },
    #[serde(rename = "admin.module_secret_move")]
    ModuleSecretMove { v: u32, from: String, to: String },
    #[serde(rename = "admin.module_secret_put_back")]
    ModuleSecretPutBack {
        v: u32,
        module: String,
        name: String,
    },
    #[serde(rename = "admin.module_secret_set_aside")]
    ModuleSecretSetAside {
        v: u32,
        module: String,
        name: String,
        expected_version: u64,
    },
    /// `ck auth secret revoke`: remove one grant by id, keeping the secret itself.
    #[serde(rename = "admin.secret_revoke_grant")]
    #[serde(deserialize_with = "secret_revoke_grant_fields")]
    SecretRevokeGrant {
        v: u32,
        #[serde(flatten)]
        request: SecretRevokeGrantRequest,
    },
    /// `ck auth secret home set <member-id>|self` and `ck auth secret home unset`: name
    /// the vault that holds this account's agent secrets (`secrets.home_member`).
    ///
    /// Setting `self` or clearing the setting is a local write and runs offline too.
    /// Naming a member runs only on the live daemon. An id that is this computer's own
    /// (the stored self id, or the id callosum computes for this computer) is stored as
    /// `self`; any other id must be a member callosum shows as paired.
    #[serde(rename = "admin.secret_home_set")]
    SecretHomeSet { v: u32, home: SecretHomeTarget },
    /// Set this vault's own member id (`fed-computer:<fp>`), which it writes into every
    /// `requester`, `home`, `sender` and `receiver` field it emits. Peers check those
    /// against the authenticated caller, so a wrong value fails closed.
    ///
    /// Runs only on the live daemon: it first asks callosum which member id this
    /// computer has and refuses a typed id that differs, so a mistyped id can never
    /// be stored.
    #[serde(rename = "admin.federation_self_set")]
    FederationSelfSet { v: u32, member: String },
    /// `ck auth transfer init --self <member>`: create this vault's transfer key
    /// (`kem:vault-transfer:1`) when it has none, grant callosum the one announce read on
    /// it, and set the self id. Daemon-only, for the same self-id check as
    /// [`AdminOpBody::FederationSelfSet`].
    #[serde(rename = "admin.transfer_init")]
    TransferInit { v: u32, self_member: String },
    /// `ck auth transfer init --replace`: replace a transfer key found off `Active`,
    /// rejecting every pending incoming transfer and abandoning every outgoing one.
    #[serde(rename = "admin.transfer_recover")]
    TransferRecover { v: u32 },
    /// `ck auth transfer send --id <credential> --to <member>`. Daemon-only: it looks up
    /// the receiver's announced key and delivers the sealed envelope.
    #[serde(rename = "admin.transfer_send")]
    TransferSend {
        v: u32,
        credential_id: String,
        to: String,
    },
    /// `ck auth transfer send --resume <transfer-id>`: redeliver a stored envelope.
    #[serde(rename = "admin.transfer_resume")]
    TransferResume { v: u32, transfer_id: String },
    /// `ck auth move --id <login> --to <computer>`: let another of the person's computers
    /// hold a login from now on. Daemon-only: the two vaults talk to each other. `to` is
    /// a member id, or a computer's name, which the daemon replaces by the member id
    /// before the person is asked. Asking again for the same way goes on with it.
    #[serde(rename = "admin.login_move")]
    LoginMove {
        v: u32,
        credential_id: String,
        to: String,
        /// The person agreed that the login's program handles stop working.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        drop_handles: bool,
    },
    /// `ck auth move --cancel --id <login>`. Daemon-only: after the first delivery only
    /// the other vault can say whether it has the login.
    #[serde(rename = "admin.login_move_cancel")]
    LoginMoveCancel { v: u32, credential_id: String },
    /// `ck auth transfer receive`: the transfers waiting for this operator.
    #[serde(rename = "admin.transfer_receive")]
    TransferReceive { v: u32 },
    /// `ck auth transfer accept <transfer-id> --from <member> [--replace]`. Daemon-only:
    /// it looks up the sender's announced key to open the envelope again.
    #[serde(rename = "admin.transfer_accept")]
    TransferAccept {
        v: u32,
        transfer_id: String,
        from: String,
        replace: bool,
    },
    /// `ck auth transfer reject <transfer-id> --from <member>`.
    #[serde(rename = "admin.transfer_reject")]
    TransferReject {
        v: u32,
        transfer_id: String,
        from: String,
    },
    /// `ck auth remote add --id <id> --home <member>`. Daemon-only: it fetches the
    /// home's description of the login once and stores that, never the token.
    #[serde(rename = "admin.remote_add")]
    RemoteAdd {
        v: u32,
        credential_id: String,
        home: String,
    },
    /// `ck auth remote remove --id <id>`.
    #[serde(rename = "admin.remote_remove")]
    RemoteRemove { v: u32, credential_id: String },
    /// `ck auth remote list`.
    #[serde(rename = "admin.remote_list")]
    RemoteList { v: u32 },
    /// `ck auth member grant`. Daemon-only: it records the member's current pairing id,
    /// which only callosum knows.
    #[serde(rename = "admin.member_grant")]
    MemberGrant {
        v: u32,
        member: String,
        operation: MemberGrantOperation,
        selector: MemberGrantSelector,
    },
    /// `ck auth member revoke`. Needs no lookup.
    #[serde(rename = "admin.member_revoke")]
    MemberRevoke {
        v: u32,
        member: String,
        operation: MemberGrantOperation,
        selector: MemberGrantSelector,
    },
    /// `ck auth member list`.
    #[serde(rename = "admin.member_list")]
    MemberList { v: u32 },
}

impl From<crate::store::SyncResolve> for AdminOpBody {
    fn from(pick: crate::store::SyncResolve) -> Self {
        Self::SyncResolve {
            v: ADMIN_OP_SCHEMA_V1,
            id: pick.id,
            keep: pick.keep,
            candidates: pick.candidates.map(|pairs| serde_json::json!(pairs)),
        }
    }
}

/// Redacted `Debug`, hand-written rather than derived, and NOT only because of the
/// boxed `VaultRecord` -- that one is fixed transitively now that `VaultRecord` redacts
/// its own payload.
///
/// THE VARIANT THAT MADE THIS NECESSARY IS `RevokeHandle`. Its `handle` is the RAW
/// `ckh_...` bearer, not a hash: `apply` passes it straight to `store.revoke_handle`,
/// which hashes it there (`handle_hash(raw_handle)`). A capability handle in a log is
/// strictly worse than an encrypted payload in one -- it needs no key, no decoding, and
/// no vault access to use. Anyone who can read the line can read the credential it
/// grants, until someone notices and revokes it.
///
/// A MANUAL IMPL RATHER THAN A REDACTING NEWTYPE, deliberately: this enum IS the MAC
/// transcript, verified byte-for-byte on the admin route, so nothing that could perturb
/// its serialization belongs anywhere near it. A `Debug` impl cannot; a serde-adjacent
/// type change could.
///
/// The exhaustive match is the forcing function. A new variant carrying a new secret
/// will not compile until someone has decided how it renders, which is the property a
/// derive gives up.
impl std::fmt::Debug for AdminOpBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminOpBody::SshKeyAgentAllow { v, id, targets } => f
                .debug_struct("SshKeyAgentAllow")
                .field("v", v)
                .field("id", id)
                .field("targets", targets)
                .finish(),
            AdminOpBody::SshKeyAgentDeny { v, id } => f
                .debug_struct("SshKeyAgentDeny")
                .field("v", v)
                .field("id", id)
                .finish(),
            AdminOpBody::SigningPublicKey { v, id } => f
                .debug_struct("SigningPublicKey")
                .field("v", v)
                .field("id", id)
                .finish(),
            AdminOpBody::ProviderSet {
                v,
                service,
                categories,
                provider_ids,
                hosts,
                auth_header,
                auth_scheme,
                fusiform_provider_id,
            } => f
                .debug_struct("ProviderSet")
                .field("v", v)
                .field("service", service)
                .field("categories", categories)
                .field("provider_ids", provider_ids)
                .field("hosts", hosts)
                .field("auth_header", auth_header)
                .field("auth_scheme", auth_scheme)
                .field("fusiform_provider_id", fusiform_provider_id)
                .finish(),
            AdminOpBody::ProviderRemove { v, service } => f
                .debug_struct("ProviderRemove")
                .field("v", v)
                .field("service", service)
                .finish(),
            AdminOpBody::PolicyRootShow { v }
            | AdminOpBody::RecoveryPasskeyPhoneRequest { v }
            | AdminOpBody::GitHubAppRelaySlotOpen { v } => {
                f.debug_struct(self.op_name()).field("v", v).finish()
            }
            AdminOpBody::RelayKey(args) => f.debug_tuple(self.op_name()).field(args).finish(),
            AdminOpBody::RecoveryKeyCreatePrepare { v, replace } => f
                .debug_struct(self.op_name())
                .field("v", v)
                .field("replace", replace)
                .finish(),
            AdminOpBody::RecoveryPasskeyPhoneStatus { v, .. }
            | AdminOpBody::RecoveryPasswordFileCreate { v, .. }
            | AdminOpBody::RecoveryKeyCreateConfirm { v, .. }
            | AdminOpBody::RecoveryTransferStatus(RecoveryTransferStatusArgs { v, .. })
            | AdminOpBody::RecoveryTransferStart(RecoveryTransferStartArgs { v, .. })
            | AdminOpBody::RecoveryTransferCancel(RecoveryTransferCancelArgs { v, .. }) => f
                .debug_struct(self.op_name())
                .field("v", v)
                .finish_non_exhaustive(),
            AdminOpBody::GitHubAppManifestPrepare { v, .. }
            | AdminOpBody::GitHubAppInstallCheck { v, .. }
            | AdminOpBody::GitHubAppRelayRetry { v, .. }
            | AdminOpBody::GitHubAppWebhookRotate { v, .. }
            | AdminOpBody::GitHubAppCreateApprove { v, .. }
            | AdminOpBody::GitHubAppCreateComplete { v, .. } => f
                .debug_struct(self.op_name())
                .field("v", v)
                .finish_non_exhaustive(),
            AdminOpBody::SecretSwitchStatus(SecretSwitchStatusArgs { v }) => {
                f.debug_struct(self.op_name()).field("v", v).finish()
            }
            AdminOpBody::SecretSwitchDryRun(SecretSwitchArgs {
                v,
                confirmed_readers,
            })
            | AdminOpBody::SecretSwitchStart(SecretSwitchArgs {
                v,
                confirmed_readers,
            }) => f
                .debug_struct(self.op_name())
                .field("v", v)
                .field("confirmed_readers", confirmed_readers)
                .finish(),
            AdminOpBody::OperatorSign { v, id, .. } => f
                .debug_struct("OperatorSign")
                .field("v", v)
                .field("id", id)
                .field("payload_b64", &"<redacted>")
                .finish(),
            AdminOpBody::Store {
                v,
                id,
                record,
                audit_op,
                mode,
                ..
            } => f
                .debug_struct("Store")
                .field("v", v)
                .field("id", id)
                // VaultRecord redacts its own payload.
                .field("record", record)
                .field("audit_op", audit_op)
                .field("mode", mode)
                .finish(),
            AdminOpBody::StoreWithMediaChoice {
                v,
                id,
                audit_op,
                mode,
                media,
                ..
            } => f
                .debug_struct("StoreWithMediaChoice")
                .field("v", v)
                .field("id", id)
                .field("record", &"<redacted>")
                .field("audit_op", audit_op)
                .field("mode", mode)
                .field("media", media)
                .finish(),
            AdminOpBody::StoreWithCategories {
                v,
                id,
                record,
                categories,
                ..
            } => f
                .debug_struct("StoreWithCategories")
                .field("v", v)
                .field("id", id)
                .field("record", record)
                .field("categories", categories)
                .finish(),
            AdminOpBody::StoreWithIdentityPolicy {
                v,
                id,
                record,
                audit_op,
                clear_identity,
                keep_granted_scopes,
                replace_account,
                ..
            } => f
                .debug_struct("StoreWithIdentityPolicy")
                .field("v", v)
                .field("id", id)
                .field("record", record)
                .field("audit_op", audit_op)
                .field("clear_identity", clear_identity)
                .field("keep_granted_scopes", keep_granted_scopes)
                .field("replace_account", replace_account)
                .finish(),
            AdminOpBody::GatewayCreate {
                v,
                id,
                record,
                audit_op,
                base_url,
                auth_header,
                auth_scheme,
                headers,
                provider_ids,
                ..
            } => f
                .debug_struct("GatewayCreate")
                .field("v", v)
                .field("id", id)
                .field("record", record)
                .field("audit_op", audit_op)
                .field("base_url", base_url)
                .field("auth_header", auth_header)
                .field("auth_scheme", auth_scheme)
                .field(
                    "header_names",
                    &headers
                        .iter()
                        .map(|header| &header.name)
                        .collect::<Vec<_>>(),
                )
                .field("provider_ids", provider_ids)
                .finish(),
            AdminOpBody::SetIdentity { v, id, identity } => f
                .debug_struct("SetIdentity")
                .field("v", v)
                .field("id", id)
                .field("identity", identity)
                .finish(),
            AdminOpBody::Invalidate { v, id } => f
                .debug_struct("Invalidate")
                .field("v", v)
                .field("id", id)
                .finish(),
            AdminOpBody::Logout { v, id } => f
                .debug_struct("Logout")
                .field("v", v)
                .field("id", id)
                .finish(),
            AdminOpBody::Reactivate { v, id } => f
                .debug_struct("Reactivate")
                .field("v", v)
                .field("id", id)
                .finish(),
            AdminOpBody::Remove { v, id, .. } => f
                .debug_struct("Remove")
                .field("v", v)
                .field("id", id)
                .finish(),
            AdminOpBody::MintHandle { v, id } => f
                .debug_struct("MintHandle")
                .field("v", v)
                .field("id", id)
                .finish(),
            // The one that matters: a live bearer token.
            AdminOpBody::RevokeHandle { v, .. } => f
                .debug_struct("RevokeHandle")
                .field("v", v)
                .field("handle", &"<redacted>")
                .finish(),
            AdminOpBody::RevokeHandleByHash { v, handle_hash } => f
                .debug_struct("RevokeHandleByHash")
                .field("v", v)
                .field("handle_hash", handle_hash)
                .finish(),
            AdminOpBody::RevokeAllHandles { v, id } => f
                .debug_struct("RevokeAllHandles")
                .field("v", v)
                .field("id", id)
                .finish(),
            AdminOpBody::GrantCreate {
                v,
                principal_id,
                credential_prefix,
                operation,
            } => f
                .debug_struct("GrantCreate")
                .field("v", v)
                .field("principal_id", principal_id)
                .field("credential_prefix", credential_prefix)
                .field("operation", operation)
                .finish(),
            AdminOpBody::GrantRevoke {
                v,
                principal_id,
                credential_prefix,
                operation,
            } => f
                .debug_struct("GrantRevoke")
                .field("v", v)
                .field("principal_id", principal_id)
                .field("credential_prefix", credential_prefix)
                .field("operation", operation)
                .finish(),
            AdminOpBody::EnrollApprove {
                v,
                request_id,
                final_name,
                keep_grants,
                display_name,
                grant_requested,
            } => f
                .debug_struct("EnrollApprove")
                .field("v", v)
                .field("request_id", request_id)
                .field("final_name", final_name)
                .field("display_name", display_name)
                .field("keep_grants", keep_grants)
                .field("grant_requested", grant_requested)
                .finish(),
            AdminOpBody::EnrollLabel {
                v,
                name,
                display_name,
            } => f
                .debug_struct("EnrollLabel")
                .field("v", v)
                .field("name", name)
                .field("display_name", display_name)
                .finish(),
            AdminOpBody::EnrollDeny { v, request_id } => f
                .debug_struct("EnrollDeny")
                .field("v", v)
                .field("request_id", request_id)
                .finish(),
            AdminOpBody::EnrollRevoke { v, name } => f
                .debug_struct("EnrollRevoke")
                .field("v", v)
                .field("name", name)
                .finish(),
            AdminOpBody::EnrollReissue { v, name } => f
                .debug_struct("EnrollReissue")
                .field("v", v)
                .field("name", name)
                .finish(),
            AdminOpBody::GrantCreateV2 {
                v,
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
            } => f
                .debug_struct("GrantCreateV2")
                .field("v", v)
                .field("principal_kind", principal_kind)
                .field("principal_id", principal_id)
                .field("selector_kind", selector_kind)
                .field("selector", selector)
                .field("operation", operation)
                .finish(),
            AdminOpBody::GrantRevokeV2 {
                v,
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
            } => f
                .debug_struct("GrantRevokeV2")
                .field("v", v)
                .field("principal_kind", principal_kind)
                .field("principal_id", principal_id)
                .field("selector_kind", selector_kind)
                .field("selector", selector)
                .field("operation", operation)
                .finish(),
            AdminOpBody::SetCategory {
                v,
                credential_id,
                mode,
                categories,
                ..
            } => f
                .debug_struct("SetCategory")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("mode", mode)
                .field("categories", categories)
                .finish(),
            AdminOpBody::SetProviders {
                v,
                credential_id,
                mode,
                provider_ids,
                ..
            } => f
                .debug_struct("SetProviders")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("mode", mode)
                .field("provider_ids", provider_ids)
                .finish(),
            AdminOpBody::SetPlan {
                v,
                credential_id,
                plan_tier,
                since_ms,
                ..
            } => f
                .debug_struct("SetPlan")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("plan_tier", plan_tier)
                .field("since_ms", since_ms)
                .finish(),
            AdminOpBody::SetChargeBasis {
                v,
                credential_id,
                incarnation,
                charge_basis,
                allowance,
                ..
            } => f
                .debug_struct("SetChargeBasis")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("incarnation", incarnation)
                .field("charge_basis", charge_basis)
                .field("has_allowance", &allowance.is_some())
                .finish(),
            AdminOpBody::SetThisComputerOnly {
                v,
                credential_id,
                this_computer_only,
                incarnation,
                items,
            } => f
                .debug_struct("SetThisComputerOnly")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("this_computer_only", this_computer_only)
                .field("incarnation", incarnation)
                .field("items", items)
                .finish(),
            AdminOpBody::ClearCondition { v, credential_id } => f
                .debug_struct("ClearCondition")
                .field("v", v)
                .field("credential_id", credential_id)
                .finish(),
            AdminOpBody::LostLoginDrop { v, credential_id } => f
                .debug_struct("LostLoginDrop")
                .field("v", v)
                .field("credential_id", credential_id)
                .finish(),
            AdminOpBody::SyncResolve { .. } => f.write_str("SyncResolve(..)"),
            AdminOpBody::SyncClearCondition { .. } => f.write_str("SyncClearCondition(..)"),
            AdminOpBody::Reclassify { v, force } => f
                .debug_struct("Reclassify")
                .field("v", v)
                .field("force", force)
                .finish(),
            AdminOpBody::Approval {
                v,
                credential_id,
                artifact_sha256,
                approver,
            } => f
                .debug_struct("Approval")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("artifact_sha256", artifact_sha256)
                .field("approver", approver)
                .finish(),
            AdminOpBody::Status { v } => f.debug_struct("Status").field("v", v).finish(),
            AdminOpBody::ApprovalPreview { v, .. } => f
                .debug_struct("ApprovalPreview")
                .field("v", v)
                .finish_non_exhaustive(),
            AdminOpBody::SecretBasicAuthSet { v, enabled } => f
                .debug_struct("SecretBasicAuthSet")
                .field("v", v)
                .field("enabled", enabled)
                .finish(),
            AdminOpBody::SecretMultiHostSet { v, enabled } => f
                .debug_struct("SecretMultiHostSet")
                .field("v", v)
                .field("enabled", enabled)
                .finish(),
            AdminOpBody::SecretLocalProgramsSet { v, enabled } => f
                .debug_struct("SecretLocalProgramsSet")
                .field("v", v)
                .field("enabled", enabled)
                .finish(),
            AdminOpBody::SecretDesktopConfirmSet { v, enabled } => f
                .debug_struct("SecretDesktopConfirmSet")
                .field("v", v)
                .field("enabled", enabled)
                .finish(),
            AdminOpBody::SecretPhoneGateSet { v, enabled } => f
                .debug_struct("SecretPhoneGateSet")
                .field("v", v)
                .field("enabled", enabled)
                .finish(),
            AdminOpBody::SecretPut(body) => body.fmt(f),
            AdminOpBody::SecretEdit(_) => f.write_str("SecretEdit(..)"),
            AdminOpBody::SecretSetThisComputerOnly {
                v,
                name,
                this_computer_only,
                incarnation,
                items,
            } => f
                .debug_struct("SecretSetThisComputerOnly")
                .field("v", v)
                .field("name", name)
                .field("this_computer_only", this_computer_only)
                .field("incarnation", incarnation)
                .field("items", items)
                .finish(),
            AdminOpBody::ModuleSecretList { v, module } => f
                .debug_struct("ModuleSecretList")
                .field("v", v)
                .field("module", module)
                .finish(),
            AdminOpBody::ModuleSecretDelete { v, module, name } => f
                .debug_struct("ModuleSecretDelete")
                .field("v", v)
                .field("module", module)
                .field("name", name)
                .finish(),
            AdminOpBody::ModuleSecretMove { v, from, to } => f
                .debug_struct("ModuleSecretMove")
                .field("v", v)
                .field("from", from)
                .field("to", to)
                .finish(),
            AdminOpBody::ModuleSecretPutBack { v, module, name } => f
                .debug_struct("ModuleSecretPutBack")
                .field("v", v)
                .field("module", module)
                .field("name", name)
                .finish(),
            AdminOpBody::ModuleSecretSetAside {
                v,
                module,
                name,
                expected_version,
            } => f
                .debug_struct("ModuleSecretSetAside")
                .field("v", v)
                .field("module", module)
                .field("name", name)
                .field("expected_version", expected_version)
                .finish(),
            AdminOpBody::SecretDelete {
                v, name, computer, ..
            } => f
                .debug_struct("SecretDelete")
                .field("v", v)
                .field("name", name)
                .field("computer", computer)
                .finish(),
            AdminOpBody::SecretRevokeGrant { v, request } => {
                let mut debug = f.debug_struct("SecretRevokeGrant");
                debug.field("v", v);
                match request {
                    SecretRevokeGrantRequest::Plain { grant_id } => {
                        debug.field("grant_id", grant_id)
                    }
                    SecretRevokeGrantRequest::Shown { .. } => debug.field("shown", &"<reference>"),
                }
                .finish()
            }
            AdminOpBody::SecretHomeSet { v, home } => f
                .debug_struct("SecretHomeSet")
                .field("v", v)
                .field("home", home)
                .finish(),
            AdminOpBody::FederationGateSet { v, enabled } => f
                .debug_struct("FederationGateSet")
                .field("v", v)
                .field("enabled", enabled)
                .finish(),
            AdminOpBody::FederationSelfSet { v, member } => f
                .debug_struct("FederationSelfSet")
                .field("v", v)
                .field("member", member)
                .finish(),
            // None of the federation admin ops carries secret material: member ids,
            // credential ids and transfer ids are all non-secret.
            AdminOpBody::TransferInit { v, self_member } => f
                .debug_struct("TransferInit")
                .field("v", v)
                .field("self_member", self_member)
                .finish(),
            AdminOpBody::TransferRecover { v } => {
                f.debug_struct("TransferRecover").field("v", v).finish()
            }
            AdminOpBody::TransferSend {
                v,
                credential_id,
                to,
            } => f
                .debug_struct("TransferSend")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("to", to)
                .finish(),
            AdminOpBody::LoginMove {
                v,
                credential_id,
                to,
                drop_handles,
            } => f
                .debug_struct("LoginMove")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("to", to)
                .field("drop_handles", drop_handles)
                .finish(),
            AdminOpBody::LoginMoveCancel { v, credential_id } => f
                .debug_struct("LoginMoveCancel")
                .field("v", v)
                .field("credential_id", credential_id)
                .finish(),
            AdminOpBody::TransferResume { v, transfer_id } => f
                .debug_struct("TransferResume")
                .field("v", v)
                .field("transfer_id", transfer_id)
                .finish(),
            AdminOpBody::TransferReceive { v } => {
                f.debug_struct("TransferReceive").field("v", v).finish()
            }
            AdminOpBody::TransferAccept {
                v,
                transfer_id,
                from,
                replace,
            } => f
                .debug_struct("TransferAccept")
                .field("v", v)
                .field("transfer_id", transfer_id)
                .field("from", from)
                .field("replace", replace)
                .finish(),
            AdminOpBody::TransferReject {
                v,
                transfer_id,
                from,
            } => f
                .debug_struct("TransferReject")
                .field("v", v)
                .field("transfer_id", transfer_id)
                .field("from", from)
                .finish(),
            AdminOpBody::RemoteAdd {
                v,
                credential_id,
                home,
            } => f
                .debug_struct("RemoteAdd")
                .field("v", v)
                .field("credential_id", credential_id)
                .field("home", home)
                .finish(),
            AdminOpBody::RemoteRemove { v, credential_id } => f
                .debug_struct("RemoteRemove")
                .field("v", v)
                .field("credential_id", credential_id)
                .finish(),
            AdminOpBody::RemoteList { v } => f.debug_struct("RemoteList").field("v", v).finish(),
            AdminOpBody::MemberGrant {
                v,
                member,
                operation,
                selector,
            } => f
                .debug_struct("MemberGrant")
                .field("v", v)
                .field("member", member)
                .field("operation", operation)
                .field("selector", selector)
                .finish(),
            AdminOpBody::MemberRevoke {
                v,
                member,
                operation,
                selector,
            } => f
                .debug_struct("MemberRevoke")
                .field("v", v)
                .field("member", member)
                .field("operation", operation)
                .field("selector", selector)
                .finish(),
            AdminOpBody::MemberList { v } => f.debug_struct("MemberList").field("v", v).finish(),
        }
    }
}

impl AdminOpBody {
    /// The schema version this op declares.
    pub fn schema_version(&self) -> u32 {
        match self {
            AdminOpBody::SshKeyAgentAllow { v, .. } | AdminOpBody::SshKeyAgentDeny { v, .. } => *v,
            AdminOpBody::Store { v, .. }
            | AdminOpBody::StoreWithMediaChoice { v, .. }
            | AdminOpBody::StoreWithCategories { v, .. }
            | AdminOpBody::GatewayCreate { v, .. }
            | AdminOpBody::ProviderSet { v, .. }
            | AdminOpBody::ProviderRemove { v, .. }
            | AdminOpBody::OperatorSign { v, .. }
            | AdminOpBody::SigningPublicKey { v, .. }
            | AdminOpBody::PolicyRootShow { v }
            | AdminOpBody::GitHubAppManifestPrepare { v, .. }
            | AdminOpBody::GitHubAppInstallCheck { v, .. }
            | AdminOpBody::GitHubAppRelaySlotOpen { v }
            | AdminOpBody::RelayKey(RelayKeyArgs { v, .. })
            | AdminOpBody::RecoveryPasskeyPhoneRequest { v }
            | AdminOpBody::RecoveryPasskeyPhoneStatus { v, .. }
            | AdminOpBody::RecoveryKeyCreatePrepare { v, .. }
            | AdminOpBody::RecoveryPasswordFileCreate { v, .. }
            | AdminOpBody::RecoveryKeyCreateConfirm { v, .. }
            | AdminOpBody::RecoveryTransferStatus(RecoveryTransferStatusArgs { v, .. })
            | AdminOpBody::RecoveryTransferCancel(RecoveryTransferCancelArgs { v, .. })
            | AdminOpBody::RecoveryTransferStart(RecoveryTransferStartArgs { v, .. })
            | AdminOpBody::GitHubAppCreateApprove { v, .. }
            | AdminOpBody::GitHubAppCreateComplete { v, .. }
            | AdminOpBody::GitHubAppRelayRetry { v, .. }
            | AdminOpBody::GitHubAppWebhookRotate { v, .. }
            | AdminOpBody::SecretSwitchDryRun(SecretSwitchArgs { v, .. })
            | AdminOpBody::SecretSwitchStatus(SecretSwitchStatusArgs { v })
            | AdminOpBody::SecretSwitchStart(SecretSwitchArgs { v, .. })
            | AdminOpBody::StoreWithIdentityPolicy { v, .. }
            | AdminOpBody::SetIdentity { v, .. }
            | AdminOpBody::Invalidate { v, .. }
            | AdminOpBody::Logout { v, .. }
            | AdminOpBody::Reactivate { v, .. }
            | AdminOpBody::Remove { v, .. }
            | AdminOpBody::MintHandle { v, .. }
            | AdminOpBody::RevokeHandle { v, .. }
            | AdminOpBody::RevokeHandleByHash { v, .. }
            | AdminOpBody::RevokeAllHandles { v, .. }
            | AdminOpBody::GrantCreate { v, .. }
            | AdminOpBody::GrantRevoke { v, .. }
            | AdminOpBody::GrantCreateV2 { v, .. }
            | AdminOpBody::GrantRevokeV2 { v, .. }
            | AdminOpBody::SetCategory { v, .. }
            | AdminOpBody::SetProviders { v, .. }
            | AdminOpBody::SetPlan { v, .. }
            | AdminOpBody::SetChargeBasis { v, .. }
            | AdminOpBody::SetThisComputerOnly { v, .. }
            | AdminOpBody::ClearCondition { v, .. }
            | AdminOpBody::LostLoginDrop { v, .. }
            | AdminOpBody::SyncResolve { v, .. }
            | AdminOpBody::SyncClearCondition { v, .. }
            | AdminOpBody::Reclassify { v, .. }
            | AdminOpBody::Approval { v, .. }
            | AdminOpBody::EnrollApprove { v, .. }
            | AdminOpBody::EnrollLabel { v, .. }
            | AdminOpBody::EnrollDeny { v, .. }
            | AdminOpBody::EnrollRevoke { v, .. }
            | AdminOpBody::EnrollReissue { v, .. }
            | AdminOpBody::FederationGateSet { v, .. }
            | AdminOpBody::SecretPhoneGateSet { v, .. }
            | AdminOpBody::SecretMultiHostSet { v, .. }
            | AdminOpBody::SecretBasicAuthSet { v, .. }
            | AdminOpBody::SecretLocalProgramsSet { v, .. }
            | AdminOpBody::SecretDesktopConfirmSet { v, .. }
            | AdminOpBody::SecretEdit(SecretEditArgs { v, .. })
            | AdminOpBody::SecretSetThisComputerOnly { v, .. }
            | AdminOpBody::SecretDelete { v, .. }
            | AdminOpBody::ModuleSecretList { v, .. }
            | AdminOpBody::ModuleSecretDelete { v, .. }
            | AdminOpBody::ModuleSecretMove { v, .. }
            | AdminOpBody::ModuleSecretPutBack { v, .. }
            | AdminOpBody::ModuleSecretSetAside { v, .. }
            | AdminOpBody::SecretRevokeGrant { v, .. }
            | AdminOpBody::SecretHomeSet { v, .. }
            | AdminOpBody::FederationSelfSet { v, .. }
            | AdminOpBody::TransferInit { v, .. }
            | AdminOpBody::TransferRecover { v }
            | AdminOpBody::TransferSend { v, .. }
            | AdminOpBody::LoginMove { v, .. }
            | AdminOpBody::LoginMoveCancel { v, .. }
            | AdminOpBody::TransferResume { v, .. }
            | AdminOpBody::TransferReceive { v }
            | AdminOpBody::TransferAccept { v, .. }
            | AdminOpBody::TransferReject { v, .. }
            | AdminOpBody::RemoteAdd { v, .. }
            | AdminOpBody::RemoteRemove { v, .. }
            | AdminOpBody::RemoteList { v }
            | AdminOpBody::MemberGrant { v, .. }
            | AdminOpBody::MemberRevoke { v, .. }
            | AdminOpBody::MemberList { v }
            | AdminOpBody::ApprovalPreview { v, .. }
            | AdminOpBody::Status { v } => *v,
            AdminOpBody::SecretPut(body) => body.version(),
        }
    }

    /// Minimum version for this body. ProviderSet also admits v3 with no new keys,
    /// which clears the descriptor rather than preserving it as a legacy v2 set does.
    pub const fn required_schema_version(&self) -> u32 {
        match self {
            AdminOpBody::Store {
                this_computer_only: Some(_),
                ..
            }
            | AdminOpBody::StoreWithCategories {
                this_computer_only: Some(_),
                ..
            } => ADMIN_OP_SCHEMA_V2,
            AdminOpBody::StoreWithMediaChoice {
                this_computer_only: Some(_),
                ..
            }
            | AdminOpBody::GatewayCreate {
                this_computer_only: Some(_),
                ..
            } => ADMIN_OP_SCHEMA_V3,
            AdminOpBody::SetThisComputerOnly { items: Some(_), .. } => ADMIN_OP_SCHEMA_V2,
            AdminOpBody::SecretPut(body) => match (body.version(), body.this_computer_only()) {
                (ADMIN_OP_SCHEMA_V4, _) => ADMIN_OP_SCHEMA_V4,
                (_, Some(_)) => ADMIN_OP_SCHEMA_V3,
                _ => ADMIN_OP_SCHEMA_V2,
            },
            AdminOpBody::SshKeyAgentAllow { .. } | AdminOpBody::SshKeyAgentDeny { .. } => {
                ADMIN_OP_SCHEMA_V2
            }
            AdminOpBody::ProviderSet {
                hosts,
                auth_header,
                auth_scheme,
                fusiform_provider_id,
                ..
            } => {
                if hosts.is_some()
                    || auth_header.is_some()
                    || auth_scheme.is_some()
                    || fusiform_provider_id.is_some()
                {
                    ADMIN_OP_SCHEMA_V3
                } else {
                    ADMIN_OP_SCHEMA_V2
                }
            }
            AdminOpBody::SecretSwitchDryRun(_)
            | AdminOpBody::SecretSwitchStatus(_)
            | AdminOpBody::SecretSwitchStart(_)
            | AdminOpBody::GrantCreateV2 { .. }
            | AdminOpBody::StoreWithMediaChoice { .. }
            | AdminOpBody::ApprovalPreview { .. }
            | AdminOpBody::RecoveryPasskeyPhoneRequest { .. }
            | AdminOpBody::RecoveryPasskeyPhoneStatus { .. }
            | AdminOpBody::RecoveryKeyCreatePrepare { .. }
            | AdminOpBody::RecoveryPasswordFileCreate { .. }
            | AdminOpBody::RecoveryKeyCreateConfirm { .. }
            | AdminOpBody::RecoveryTransferStatus(_)
            | AdminOpBody::RecoveryTransferCancel(_)
            | AdminOpBody::RecoveryTransferStart(_)
            | AdminOpBody::GatewayCreate { .. }
            | AdminOpBody::ProviderRemove { .. }
            | AdminOpBody::GrantRevokeV2 { .. }
            | AdminOpBody::SetCategory { .. }
            | AdminOpBody::SetProviders { .. }
            | AdminOpBody::SetPlan { .. }
            | AdminOpBody::SetChargeBasis { .. }
            | AdminOpBody::Reclassify { .. }
            | AdminOpBody::EnrollApprove { .. }
            | AdminOpBody::EnrollLabel { .. }
            | AdminOpBody::EnrollDeny { .. }
            | AdminOpBody::EnrollRevoke { .. }
            | AdminOpBody::EnrollReissue { .. }
            | AdminOpBody::FederationGateSet { .. }
            | AdminOpBody::SecretPhoneGateSet { .. }
            | AdminOpBody::SecretMultiHostSet { .. }
            | AdminOpBody::SecretBasicAuthSet { .. }
            | AdminOpBody::SecretLocalProgramsSet { .. }
            | AdminOpBody::SecretDesktopConfirmSet { .. }
            | AdminOpBody::SecretDelete { .. }
            | AdminOpBody::ModuleSecretList { .. }
            | AdminOpBody::ModuleSecretDelete { .. }
            | AdminOpBody::ModuleSecretMove { .. }
            | AdminOpBody::ModuleSecretPutBack { .. }
            | AdminOpBody::ModuleSecretSetAside { .. }
            | AdminOpBody::SecretRevokeGrant { .. }
            | AdminOpBody::SecretHomeSet { .. }
            | AdminOpBody::FederationSelfSet { .. }
            | AdminOpBody::TransferInit { .. }
            | AdminOpBody::TransferRecover { .. }
            | AdminOpBody::TransferSend { .. }
            | AdminOpBody::LoginMove { .. }
            | AdminOpBody::LoginMoveCancel { .. }
            | AdminOpBody::TransferResume { .. }
            | AdminOpBody::TransferReceive { .. }
            | AdminOpBody::TransferAccept { .. }
            | AdminOpBody::TransferReject { .. }
            | AdminOpBody::RemoteAdd { .. }
            | AdminOpBody::RemoteRemove { .. }
            | AdminOpBody::RemoteList { .. }
            | AdminOpBody::MemberGrant { .. }
            | AdminOpBody::MemberRevoke { .. }
            | AdminOpBody::SigningPublicKey { .. }
            | AdminOpBody::MemberList { .. } => ADMIN_OP_SCHEMA_V2,
            AdminOpBody::PolicyRootShow { .. }
            | AdminOpBody::GitHubAppManifestPrepare { .. }
            | AdminOpBody::GitHubAppInstallCheck { .. }
            | AdminOpBody::GitHubAppRelaySlotOpen { .. }
            | AdminOpBody::RelayKey(_)
            | AdminOpBody::GitHubAppCreateApprove { .. }
            | AdminOpBody::GitHubAppCreateComplete { .. }
            | AdminOpBody::GitHubAppRelayRetry { .. }
            | AdminOpBody::GitHubAppWebhookRotate { .. }
            | AdminOpBody::Store { .. }
            | AdminOpBody::StoreWithCategories { .. }
            | AdminOpBody::OperatorSign { .. }
            | AdminOpBody::SetThisComputerOnly { .. }
            | AdminOpBody::SecretSetThisComputerOnly { .. }
            | AdminOpBody::SecretEdit(_)
            | AdminOpBody::StoreWithIdentityPolicy { .. }
            | AdminOpBody::SetIdentity { .. }
            | AdminOpBody::Invalidate { .. }
            | AdminOpBody::Logout { .. }
            | AdminOpBody::Reactivate { .. }
            | AdminOpBody::Remove { .. }
            | AdminOpBody::MintHandle { .. }
            | AdminOpBody::RevokeHandle { .. }
            | AdminOpBody::RevokeHandleByHash { .. }
            | AdminOpBody::RevokeAllHandles { .. }
            | AdminOpBody::GrantCreate { .. }
            | AdminOpBody::GrantRevoke { .. }
            | AdminOpBody::Approval { .. }
            | AdminOpBody::ClearCondition { .. }
            | AdminOpBody::LostLoginDrop { .. }
            | AdminOpBody::SyncResolve { .. }
            | AdminOpBody::SyncClearCondition { .. }
            | AdminOpBody::Status { .. } => ADMIN_OP_SCHEMA_V1,
        }
    }

    pub fn has_valid_schema_version(&self) -> bool {
        use AdminOpBody::*;
        let newer_write_version = match self {
            Store { .. } | StoreWithCategories { .. } => Some(ADMIN_OP_SCHEMA_V2),
            StoreWithMediaChoice { .. } | GatewayCreate { .. } | SecretPut(_) => {
                Some(ADMIN_OP_SCHEMA_V3)
            }
            _ => None,
        };
        if newer_write_version == Some(self.schema_version()) {
            return true;
        }
        // A marked replacement that deletes the name from other computers.
        if matches!(self, Store { .. }) && self.schema_version() == ADMIN_OP_SCHEMA_V3 {
            return true;
        }
        // v2 deletes the name from the person's other computers when setting the mark.
        if matches!(self, SetThisComputerOnly { .. }) && self.schema_version() == ADMIN_OP_SCHEMA_V2
        {
            return true;
        }
        if matches!(self, AdminOpBody::SetChargeBasis { .. }) {
            return matches!(
                self.schema_version(),
                ADMIN_OP_SCHEMA_V2 | ADMIN_OP_SCHEMA_V3
            );
        }
        if matches!(self, AdminOpBody::ProviderSet { .. }) {
            return self.schema_version() == ADMIN_OP_SCHEMA_V3
                || (self.schema_version() == ADMIN_OP_SCHEMA_V2
                    && self.required_schema_version() == ADMIN_OP_SCHEMA_V2);
        }
        self.schema_version() == self.required_schema_version()
    }

    pub fn charge_allowance(&self) -> Result<Option<ChargeAllowance>, StoreOpError> {
        let Self::SetChargeBasis {
            v,
            charge_basis,
            allowance: Some(allowance),
            ..
        } = self
        else {
            return Ok(None);
        };
        let refusal = || StoreOpError::Encode(INVALID_CHARGE_ALLOWANCE.into());
        if *v != ADMIN_OP_SCHEMA_V3 || *charge_basis != Some(ChargeBasis::MeteredApi) {
            return Err(refusal());
        }
        ChargeAllowance::deserialize(allowance)
            .map(Some)
            .map_err(|_| refusal())
    }

    /// The credential id this op serializes against, for per-credential single-flight
    /// locking. `None` for `revoke_handle` (addressed by handle, not credential id),
    /// which therefore takes no per-id lock.
    pub fn lock_id(&self) -> Option<&str> {
        match self {
            AdminOpBody::SshKeyAgentAllow { id, .. } | AdminOpBody::SshKeyAgentDeny { id, .. } => Some(id),
            AdminOpBody::SyncResolve { id, .. } => id.strip_prefix("credential:"),
            // An approval takes the signing credential's lock: it is the record whose
            // window is about to open, so an approval racing an admin mutation of that
            // same key should serialize rather than interleave.
            AdminOpBody::Approval {
                credential_id: id, ..
            }
            | AdminOpBody::Store { id, .. }
            | AdminOpBody::StoreWithMediaChoice { id, .. }
            | AdminOpBody::StoreWithCategories { id, .. }
            | AdminOpBody::GatewayCreate { id, .. }
            | AdminOpBody::OperatorSign { id, .. }
            | AdminOpBody::StoreWithIdentityPolicy { id, .. }
            | AdminOpBody::SetIdentity { id, .. }
            | AdminOpBody::Invalidate { id, .. }
            | AdminOpBody::Logout { id, .. }
            | AdminOpBody::Reactivate { id, .. }
            | AdminOpBody::Remove { id, .. }
            | AdminOpBody::MintHandle { id, .. }
            | AdminOpBody::RevokeAllHandles { id, .. }
            | AdminOpBody::SetCategory {
                credential_id: id, ..
            }
            | AdminOpBody::SetPlan { credential_id: id, .. }
            | AdminOpBody::SetChargeBasis { credential_id: id, .. }
            | AdminOpBody::SetThisComputerOnly { credential_id: id, .. }
            | AdminOpBody::ClearCondition { credential_id: id, .. }
            | AdminOpBody::LostLoginDrop { credential_id: id, .. }
            | AdminOpBody::SetProviders {
                credential_id: id, ..
            }
            // A send serializes against other admin writes to the record it seals, and
            // a remote add or remove against other writes to the id it claims.
            | AdminOpBody::TransferSend {
                credential_id: id, ..
            }
            | AdminOpBody::LoginMove {
                credential_id: id, ..
            }
            | AdminOpBody::LoginMoveCancel { credential_id: id, .. }
            | AdminOpBody::RemoteAdd {
                credential_id: id, ..
            }
            | AdminOpBody::RemoteRemove {
                credential_id: id, ..
            } => Some(id),
            // Creating or replacing the transfer key writes that one record.
            AdminOpBody::TransferInit { .. } | AdminOpBody::TransferRecover { .. } => {
                Some(crate::federation::VAULT_TRANSFER_ID)
            }
            AdminOpBody::RevokeHandle { .. }
            | AdminOpBody::PolicyRootShow { .. }
            | AdminOpBody::SigningPublicKey { .. }
            | AdminOpBody::RecoveryPasskeyPhoneRequest { .. }
            | AdminOpBody::RecoveryPasskeyPhoneStatus { .. }
            | AdminOpBody::RecoveryKeyCreatePrepare { .. }
            | AdminOpBody::RecoveryPasswordFileCreate { .. }
            | AdminOpBody::RecoveryKeyCreateConfirm { .. }
            | AdminOpBody::RecoveryTransferStatus(_)
            | AdminOpBody::RecoveryTransferCancel(_)
            | AdminOpBody::RecoveryTransferStart(_)
            | AdminOpBody::GitHubAppManifestPrepare { .. }
            | AdminOpBody::GitHubAppInstallCheck { .. }
            | AdminOpBody::GitHubAppRelaySlotOpen { .. }
            | AdminOpBody::RelayKey(_)
            | AdminOpBody::GitHubAppCreateApprove { .. }
            | AdminOpBody::GitHubAppCreateComplete { .. }
            | AdminOpBody::GitHubAppRelayRetry { .. }
            | AdminOpBody::GitHubAppWebhookRotate { .. }
            // Recording owners can write many Apps, so no single credential lock fits.
            // Its one write transaction orders it against refreshes of each App.
            // The switch commits the mode in one store transaction that names no
            // credential; the fenced write orders it.
            | AdminOpBody::SecretSwitchDryRun(_)
            | AdminOpBody::SecretSwitchStatus(_)
            | AdminOpBody::SecretSwitchStart(_)
            | AdminOpBody::ProviderSet { .. }
            | AdminOpBody::ProviderRemove { .. }
            | AdminOpBody::RevokeHandleByHash { .. }
            | AdminOpBody::GrantCreate { .. }
            | AdminOpBody::GrantRevoke { .. }
            | AdminOpBody::GrantCreateV2 { .. }
            | AdminOpBody::GrantRevokeV2 { .. }
            | AdminOpBody::Reclassify { .. }
            // Enrollment ops take NO per-credential lock: they mutate the consumer
            // ledger, not any credential's record, so there is no id to serialize on.
            // The store's fenced write is what orders them against each other.
            | AdminOpBody::EnrollApprove { .. }
            | AdminOpBody::EnrollLabel { .. }
            | AdminOpBody::EnrollDeny { .. }
            | AdminOpBody::EnrollRevoke { .. }
            | AdminOpBody::EnrollReissue { .. }
            // Federation settings belong to no credential; the fenced write orders them.
            // Federation settings belong to no credential; the fenced write orders them.
            // Agent secrets do not live in the `credentials` table at all, so the three
            // value ops have no credential id to serialize on either: the fenced write
            // orders them against each other and against the phone path's transactions.
            | AdminOpBody::FederationGateSet { .. }
            | AdminOpBody::SecretPhoneGateSet { .. }
            | AdminOpBody::SecretMultiHostSet { .. }
            | AdminOpBody::SecretBasicAuthSet { .. }
            | AdminOpBody::SecretLocalProgramsSet { .. }
            | AdminOpBody::SecretDesktopConfirmSet { .. }
            | AdminOpBody::SecretPut(_)
            | AdminOpBody::SecretEdit(_)
            | AdminOpBody::SecretSetThisComputerOnly { .. }
            | AdminOpBody::SecretDelete { .. }
            | AdminOpBody::ModuleSecretList { .. }
            | AdminOpBody::ModuleSecretDelete { .. }
            | AdminOpBody::ModuleSecretMove { .. }
            | AdminOpBody::ModuleSecretPutBack { .. }
            | AdminOpBody::ModuleSecretSetAside { .. }
            | AdminOpBody::SecretRevokeGrant { .. }
            | AdminOpBody::SecretHomeSet { .. }
            | AdminOpBody::FederationSelfSet { .. }
            // A resume, receive, reject, list or member grant writes no credential
            // record. An accept's record id is known only from its stored pending row,
            // so the daemon's federation path takes that lock itself.
            | AdminOpBody::TransferResume { .. }
            | AdminOpBody::TransferReceive { .. }
            | AdminOpBody::TransferAccept { .. }
            | AdminOpBody::TransferReject { .. }
            | AdminOpBody::RemoteList { .. }
            | AdminOpBody::MemberGrant { .. }
            | AdminOpBody::MemberRevoke { .. }
            | AdminOpBody::MemberList { .. }
            | AdminOpBody::ApprovalPreview { .. }
            | AdminOpBody::SyncClearCondition { .. }
            | AdminOpBody::Status { .. } => None,
        }
    }

    pub fn check_store_mode(&self) -> Result<(), StoreOpError> {
        if matches!(self, Self::StoreWithMediaChoice { mode, .. } if !matches!(mode, StoreMode::Create))
        {
            return Err(StoreOpError::Encode(
                "invalid_params: a media choice is only valid for a create".into(),
            ));
        }
        Ok(())
    }

    /// Check before dispatch, including operations that never reach the synchronous applier.
    pub fn check_managed_credential(&self) -> Result<(), StoreOpError> {
        // Vault-managed credentials never become live sync candidates. Resolve
        // must report them like any missing pick.
        if matches!(self, Self::SyncResolve { .. }) {
            return Ok(());
        }
        if let Some(id) = self.lock_id() {
            crate::store::check_github_app_companion_id(id)?;
            // Federation refuses these requests at its own boundary without
            // disclosing whether the local vault has an entry of that name.
            if !matches!(self, Self::TransferSend { .. } | Self::RemoteAdd { .. }) {
                crate::store::check_relay_own_mutation(id)?;
            }
        }
        Ok(())
    }

    /// Serialize to the exact bytes the caller MACs and the module verifies. The
    /// caller sends THESE bytes verbatim; the module verifies THESE bytes before
    /// decoding — so serialization non-canonicality is irrelevant (the bytes are
    /// the contract, not a re-derived form).
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// The variant's own discriminators, for diagnostics (`Store` reports which op it
    /// refused without nesting the whole body).
    pub fn op_name(&self) -> &'static str {
        match self {
            AdminOpBody::ApprovalPreview { .. } => "admin.approval_preview",
            AdminOpBody::SshKeyAgentAllow { .. } => "admin.ssh_key_agent_allow",
            AdminOpBody::SshKeyAgentDeny { .. } => "admin.ssh_key_agent_deny",
            AdminOpBody::OperatorSign { .. } => "admin.operator_sign",
            AdminOpBody::PolicyRootShow { .. } => "admin.policy_root_show",
            AdminOpBody::SigningPublicKey { .. } => "admin.signing_public_key",
            AdminOpBody::GitHubAppManifestPrepare { .. } => "admin.github_app_manifest_prepare",
            AdminOpBody::GitHubAppInstallCheck { .. } => "admin.github_app_install_check",
            AdminOpBody::GitHubAppRelaySlotOpen { .. } => "admin.github_app_relay_slot_open",
            AdminOpBody::RelayKey(_) => "admin.relay_key",
            AdminOpBody::RecoveryPasskeyPhoneRequest { .. } => "recovery.passkey_phone_request",
            AdminOpBody::RecoveryPasskeyPhoneStatus { .. } => "recovery.passkey_phone_status",
            AdminOpBody::RecoveryKeyCreatePrepare { .. } => "recovery.key_create_prepare",
            AdminOpBody::RecoveryPasswordFileCreate { .. } => "recovery.password_file_create",
            AdminOpBody::RecoveryKeyCreateConfirm { .. } => "recovery.key_create_confirm",
            AdminOpBody::RecoveryTransferStatus(_) => "recovery.transfer_status",
            AdminOpBody::RecoveryTransferCancel(_) => "recovery.transfer_cancel",
            AdminOpBody::RecoveryTransferStart(_) => "recovery.transfer_start",
            AdminOpBody::GitHubAppCreateApprove { .. } => "admin.github_app_create_approve",
            AdminOpBody::GitHubAppCreateComplete { .. } => "admin.github_app_create_complete",
            AdminOpBody::GitHubAppRelayRetry { .. } => "admin.github_app_relay_retry",
            AdminOpBody::GitHubAppWebhookRotate { .. } => "admin.github_app_webhook_rotate",
            AdminOpBody::SecretSwitchDryRun(_) => "admin.secret_switch_dry_run",
            AdminOpBody::SecretSwitchStatus(_) => "admin.secret_switch_status",
            AdminOpBody::SecretSwitchStart(_) => "admin.secret_switch_start",
            AdminOpBody::ProviderSet { .. } => "admin.provider_set",
            AdminOpBody::ProviderRemove { .. } => "admin.provider_remove",
            AdminOpBody::Store { .. } => "admin.store",
            AdminOpBody::StoreWithMediaChoice { .. } => "admin.store_with_media_choice",
            AdminOpBody::StoreWithCategories { .. } => "admin.store_with_categories",
            AdminOpBody::GatewayCreate { .. } => "admin.gateway_create",
            AdminOpBody::StoreWithIdentityPolicy { .. } => "admin.store_with_identity_policy",
            AdminOpBody::SetIdentity { .. } => "admin.set_identity",
            AdminOpBody::Invalidate { .. } => "admin.invalidate",
            AdminOpBody::Logout { .. } => "admin.logout",
            AdminOpBody::Reactivate { .. } => "admin.reactivate",
            AdminOpBody::Remove { .. } => "admin.remove",
            AdminOpBody::MintHandle { .. } => "admin.mint_handle",
            AdminOpBody::RevokeHandle { .. } => "admin.revoke_handle",
            AdminOpBody::RevokeHandleByHash { .. } => "admin.revoke_handle_by_hash",
            AdminOpBody::RevokeAllHandles { .. } => "admin.revoke_all_handles",
            AdminOpBody::GrantCreate { .. } => "admin.grant_create",
            AdminOpBody::GrantRevoke { .. } => "admin.grant_revoke",
            AdminOpBody::GrantCreateV2 { .. } => "admin.grant_create_v2",
            AdminOpBody::GrantRevokeV2 { .. } => "admin.grant_revoke_v2",
            AdminOpBody::EnrollApprove { .. } => "admin.enroll_approve",
            AdminOpBody::EnrollLabel { .. } => "admin.enroll_label",
            AdminOpBody::EnrollDeny { .. } => "admin.enroll_deny",
            AdminOpBody::EnrollRevoke { .. } => "admin.enroll_revoke",
            AdminOpBody::EnrollReissue { .. } => "admin.enroll_reissue",
            AdminOpBody::SetCategory { .. } => "admin.set_category",
            AdminOpBody::SetProviders { .. } => "admin.set_providers",
            AdminOpBody::SetPlan { .. } => "admin.set_plan",
            AdminOpBody::SetChargeBasis { .. } => "admin.set_charge_basis",
            AdminOpBody::SetThisComputerOnly { .. } => "admin.set_this_computer_only",
            AdminOpBody::ClearCondition { .. } => "admin.clear_condition",
            AdminOpBody::LostLoginDrop { .. } => "admin.lost_login_drop",
            AdminOpBody::SyncResolve { .. } => "admin.sync_resolve",
            AdminOpBody::SyncClearCondition { .. } => "admin.sync_clear_condition",
            AdminOpBody::Reclassify { .. } => "admin.reclassify",
            AdminOpBody::Approval { .. } => "admin.approval",
            AdminOpBody::Status { .. } => "admin.status",
            AdminOpBody::FederationGateSet { .. } => "admin.federation_gate_set",
            AdminOpBody::SecretPhoneGateSet { .. } => "admin.secret_phone_gate_set",
            AdminOpBody::SecretMultiHostSet { .. } => "admin.secret_multi_host_set",
            AdminOpBody::SecretBasicAuthSet { .. } => "admin.secret_basic_auth_set",
            AdminOpBody::SecretLocalProgramsSet { .. } => "admin.secret_local_programs_set",
            AdminOpBody::SecretDesktopConfirmSet { .. } => "admin.secret_desktop_confirm_set",
            AdminOpBody::SecretPut(_) => "admin.secret_put",
            AdminOpBody::SecretEdit(_) => "admin.secret_edit",
            AdminOpBody::SecretSetThisComputerOnly { .. } => "admin.secret_set_this_computer_only",
            AdminOpBody::SecretDelete { .. } => "admin.secret_delete",
            AdminOpBody::ModuleSecretList { .. } => "admin.module_secret_list",
            AdminOpBody::ModuleSecretDelete { .. } => "admin.module_secret_delete",
            AdminOpBody::ModuleSecretMove { .. } => "admin.module_secret_move",
            AdminOpBody::ModuleSecretPutBack { .. } => "admin.module_secret_put_back",
            AdminOpBody::ModuleSecretSetAside { .. } => "admin.module_secret_set_aside",
            AdminOpBody::SecretRevokeGrant { .. } => "admin.secret_revoke_grant",
            AdminOpBody::SecretHomeSet { .. } => "admin.secret_home_set",
            AdminOpBody::FederationSelfSet { .. } => "admin.federation_self_set",
            AdminOpBody::TransferInit { .. } => "admin.transfer_init",
            AdminOpBody::TransferRecover { .. } => "admin.transfer_recover",
            AdminOpBody::TransferSend { .. } => "admin.transfer_send",
            AdminOpBody::LoginMove { .. } => "admin.login_move",
            AdminOpBody::LoginMoveCancel { .. } => "admin.login_move_cancel",
            AdminOpBody::TransferResume { .. } => "admin.transfer_resume",
            AdminOpBody::TransferReceive { .. } => "admin.transfer_receive",
            AdminOpBody::TransferAccept { .. } => "admin.transfer_accept",
            AdminOpBody::TransferReject { .. } => "admin.transfer_reject",
            AdminOpBody::RemoteAdd { .. } => "admin.remote_add",
            AdminOpBody::RemoteRemove { .. } => "admin.remote_remove",
            AdminOpBody::RemoteList { .. } => "admin.remote_list",
            AdminOpBody::MemberGrant { .. } => "admin.member_grant",
            AdminOpBody::MemberRevoke { .. } => "admin.member_revoke",
            AdminOpBody::MemberList { .. } => "admin.member_list",
        }
    }

    /// Whether this op needs the running daemon because it awaits an outbound call
    /// (a peer key lookup, a home fetch, a delivery). Such an op is refused by
    /// [`apply`] with `federation_requires_daemon` before any write, so the offline
    /// lease path cannot run it.
    ///
    /// The exhaustive match is the forcing function: a new op has to say
    /// here whether `apply` may run it, rather than defaulting to a synchronous
    /// half-implementation.
    pub const fn requires_daemon(&self) -> bool {
        match self {
            AdminOpBody::SshKeyAgentAllow { .. } | AdminOpBody::SshKeyAgentDeny { .. } => false,
            AdminOpBody::Store { .. }
            | AdminOpBody::StoreWithMediaChoice { .. }
            | AdminOpBody::StoreWithCategories { .. }
            | AdminOpBody::GatewayCreate { .. }
            | AdminOpBody::ProviderSet { .. }
            | AdminOpBody::ProviderRemove { .. }
            | AdminOpBody::OperatorSign { .. }
            | AdminOpBody::PolicyRootShow { .. }
            | AdminOpBody::GitHubAppManifestPrepare { .. }
            // The switch status reads only this vault's store.
            | AdminOpBody::SecretSwitchStatus(_)
            | AdminOpBody::StoreWithIdentityPolicy { .. }
            | AdminOpBody::SetIdentity { .. }
            | AdminOpBody::Invalidate { .. }
            | AdminOpBody::Logout { .. }
            | AdminOpBody::Reactivate { .. }
            | AdminOpBody::Remove { .. }
            | AdminOpBody::MintHandle { .. }
            | AdminOpBody::RevokeHandle { .. }
            | AdminOpBody::RevokeHandleByHash { .. }
            | AdminOpBody::RevokeAllHandles { .. }
            | AdminOpBody::GrantCreate { .. }
            | AdminOpBody::GrantRevoke { .. }
            | AdminOpBody::GrantCreateV2 { .. }
            | AdminOpBody::GrantRevokeV2 { .. }
            | AdminOpBody::EnrollApprove { .. }
            | AdminOpBody::EnrollLabel { .. }
            | AdminOpBody::EnrollDeny { .. }
            | AdminOpBody::EnrollRevoke { .. }
            | AdminOpBody::EnrollReissue { .. }
            | AdminOpBody::SetCategory { .. }
            | AdminOpBody::SetProviders { .. }
            | AdminOpBody::SetPlan { .. }
            | AdminOpBody::SetChargeBasis { .. }
            | AdminOpBody::SetThisComputerOnly { .. }
            | AdminOpBody::ClearCondition { .. }
            | AdminOpBody::LostLoginDrop { .. }
            | AdminOpBody::SyncResolve { .. }
            | AdminOpBody::SyncClearCondition { .. }
            | AdminOpBody::Reclassify { .. }
            | AdminOpBody::Approval { .. }
            | AdminOpBody::ApprovalPreview { .. }
            | AdminOpBody::Status { .. }
            // The gate is a store setting: a pure local write, run through `apply`
            // from the offline lease path too. The secret value ops are local too; only
            // the phone channel reaches callosum, and these three never do, which is what
            // lets an operator put and delete secrets with the daemon stopped.
            | AdminOpBody::FederationGateSet { .. }
            | AdminOpBody::SecretPhoneGateSet { .. }
            | AdminOpBody::SecretMultiHostSet { .. }
            | AdminOpBody::SecretBasicAuthSet { .. }
            | AdminOpBody::SecretLocalProgramsSet { .. }
            | AdminOpBody::SecretDesktopConfirmSet { .. }
            | AdminOpBody::SecretPut(_)
            | AdminOpBody::SecretSetThisComputerOnly { .. }
            | AdminOpBody::SecretDelete { .. }
            | AdminOpBody::ModuleSecretList { .. }
            | AdminOpBody::ModuleSecretDelete { .. }
            | AdminOpBody::ModuleSecretMove { .. }
            | AdminOpBody::ModuleSecretPutBack { .. }
            // Setting the secret home to this vault, or clearing it, is a local write.
            | AdminOpBody::SecretHomeSet {
                home: SecretHomeTarget::ThisVault | SecretHomeTarget::Unset,
                ..
            }
            // Local reads and writes with no outbound call.
            | AdminOpBody::TransferRecover { .. }
            | AdminOpBody::TransferReceive { .. }
            | AdminOpBody::TransferReject { .. }
            | AdminOpBody::RemoteRemove { .. }
            | AdminOpBody::RemoteList { .. }
            | AdminOpBody::MemberRevoke { .. }
            | AdminOpBody::SigningPublicKey { .. }
            | AdminOpBody::MemberList { .. } => false,
            AdminOpBody::SecretRevokeGrant { request, .. } => {
                matches!(request, SecretRevokeGrantRequest::Shown { .. })
            }
            // The self id is checked against the member id callosum computes for this
            // computer; a send and an accept look up a peer's announced key, a send and
            // a resume deliver, a remote add fetches from the home, and a member grant
            // reads the member's current pairing id, as does naming another member's
            // vault as the secret home.
            AdminOpBody::FederationSelfSet { .. }
            | AdminOpBody::SecretHomeSet {
                home: SecretHomeTarget::Member(_),
                ..
            }
            | AdminOpBody::TransferInit { .. }
            | AdminOpBody::TransferSend { .. }
            | AdminOpBody::LoginMove { .. }
            | AdminOpBody::LoginMoveCancel { .. }
            | AdminOpBody::TransferResume { .. }
            | AdminOpBody::TransferAccept { .. }
            | AdminOpBody::RemoteAdd { .. }
            | AdminOpBody::MemberGrant { .. } => true,
            // The question is asked by the running vault only.
            AdminOpBody::ModuleSecretSetAside { .. } => true,
            // The switch's readiness checks read Approvals, Connected Devices, Agents and
            // Projects and the sync writer's view of each outgoing stream.
            AdminOpBody::SecretEdit(_)
            | AdminOpBody::SecretSwitchDryRun(_)
            | AdminOpBody::SecretSwitchStart(_)
            | AdminOpBody::GitHubAppRelaySlotOpen { .. }
            | AdminOpBody::RelayKey(_)
            | AdminOpBody::RecoveryPasskeyPhoneRequest { .. }
            | AdminOpBody::RecoveryPasskeyPhoneStatus { .. }
            | AdminOpBody::RecoveryKeyCreatePrepare { .. }
            | AdminOpBody::RecoveryPasswordFileCreate { .. }
            | AdminOpBody::RecoveryKeyCreateConfirm { .. }
            | AdminOpBody::RecoveryTransferStatus(_)
            | AdminOpBody::RecoveryTransferCancel(_)
            | AdminOpBody::RecoveryTransferStart(_)
            | AdminOpBody::GitHubAppCreateApprove { .. }
            | AdminOpBody::GitHubAppCreateComplete { .. }
            | AdminOpBody::GitHubAppRelayRetry { .. }
            | AdminOpBody::GitHubAppWebhookRotate { .. }
            | AdminOpBody::GitHubAppInstallCheck { .. } => true,
        }
    }
}

/// Where `admin.secret_home_set` points `secrets.home_member`. On the wire it is the
/// `home` field: `"self"`, a member id, or `null` to clear the setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Option<String>", into = "Option<String>")]
pub enum SecretHomeTarget {
    /// Clear the setting: this vault serves its own secrets, as a single computer does.
    Unset,
    /// This vault is the home. Stored as the literal `self`.
    ThisVault,
    /// Another member's vault is the home (or this one, when the id equals the self id).
    Member(String),
}

impl From<Option<String>> for SecretHomeTarget {
    fn from(value: Option<String>) -> Self {
        match value.as_deref() {
            None => SecretHomeTarget::Unset,
            Some(crate::store::SECRET_HOME_SELF) => SecretHomeTarget::ThisVault,
            Some(_) => SecretHomeTarget::Member(value.expect("matched Some")),
        }
    }
}

impl From<SecretHomeTarget> for Option<String> {
    fn from(value: SecretHomeTarget) -> Self {
        match value {
            SecretHomeTarget::Unset => None,
            SecretHomeTarget::ThisVault => Some(crate::store::SECRET_HOME_SELF.to_owned()),
            SecretHomeTarget::Member(member) => Some(member),
        }
    }
}

/// The audit op an `admin.store` records: login, import, or put/overwrite. A closed
/// set so a caller cannot inject an arbitrary audit label.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminAuditOp {
    Login,
    Import,
    Put,
    Overwrite,
}

impl AdminAuditOp {
    pub fn to_audit_op(self) -> AuditOp {
        match self {
            AdminAuditOp::Login => AuditOp::Login,
            AdminAuditOp::Import => AuditOp::Import,
            AdminAuditOp::Put => AuditOp::Put,
            AdminAuditOp::Overwrite => AuditOp::Overwrite,
        }
    }
}

/// Apply an admin op to the store, auditing under `actor`. This is the ONE place
/// the mutation is applied — the running module calls it under the engine's
/// per-credential single-flight lock; the offline CLI calls it directly against the
/// leased store. Sharing it means the online and offline admin paths can never drift
/// in what a given op actually does. Returns a small non-secret JSON result (e.g. a
/// freshly minted handle, or a revoked count).
///
/// Local application checks the variant's schema version even when the caller has
/// not already checked it at the wire boundary.
pub fn apply(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
) -> Result<serde_json::Value, StoreOpError> {
    apply_with_deposit_identity(store, op, actor, context).map(|(result, _)| result)
}

/// Apply an op and return the identity sealed by a create or unconditional
/// replacement separately from the wire result. Other ops return no identity.
pub fn apply_with_deposit_identity(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
) -> Result<(serde_json::Value, Option<crate::record::RecordIdentity>), StoreOpError> {
    let mut identity = None;
    let result = apply_inner(
        store,
        op,
        actor,
        context,
        &mut identity,
        ApplyRuntime::default(),
    )?;
    Ok((result, identity))
}

/// Apply the same authenticated operator signing request after a local interactive yes.
pub fn apply_with_confirmed_account_approval(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
    plan: AccountApprovalPlan,
) -> Result<serde_json::Value, StoreOpError> {
    if !matches!(op, AdminOpBody::OperatorSign { .. }) {
        return Err(StoreOpError::ApprovalStale);
    }
    let runtime = ApplyRuntime {
        account_approval: Some(&plan),
        ..ApplyRuntime::default()
    };
    apply_inner(store, op, actor, context, &mut None, runtime)
}

/// Apply a paired-device change: the row ops (`logout`, `remove`, `reactivate`,
/// `set_plan`, `set_charge_basis`, `clear_condition`, `set_this_computer_only`,
/// `secret_set_this_computer_only`) refuse inside their own transaction when the row no
/// longer has `fence`'s incarnation. Other ops ignore the fence. Desktop callers use [`apply`], which passes none.
pub fn apply_fenced(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
    fence: IncarnationFence<'_>,
) -> Result<serde_json::Value, StoreOpError> {
    let runtime = ApplyRuntime {
        fence,
        ..ApplyRuntime::default()
    };
    apply_inner(store, op, actor, context, &mut None, runtime)
}

/// Caller context that is not part of the authenticated request body.
#[derive(Clone, Copy, Default)]
struct ApplyRuntime<'a> {
    /// The daemon's local fleet machine identity.
    machine: Option<&'a str>,
    /// The row incarnation a paired-device change was reviewed against.
    fence: IncarnationFence<'a>,
    terminal: bool,
    account_approval: Option<&'a AccountApprovalPlan>,
}

/// Apply an admin operation with the daemon's local fleet machine identity.
/// The machine id is runtime context, not part of the authenticated request body.
pub fn apply_on_machine(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
    machine: &str,
) -> Result<serde_json::Value, StoreOpError> {
    let runtime = ApplyRuntime {
        machine: Some(machine),
        ..ApplyRuntime::default()
    };
    apply_inner(store, op, actor, context, &mut None, runtime)
}

/// Apply an authenticated terminal command, online or holding the offline write lease.
/// Do not use for an Approvals card answer, an operator page or a paired device.
pub fn apply_terminal(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
    machine: Option<&str>,
) -> Result<serde_json::Value, StoreOpError> {
    let runtime = ApplyRuntime {
        machine,
        terminal: true,
        ..ApplyRuntime::default()
    };
    apply_inner(store, op, actor, context, &mut None, runtime)
}

impl AdminOpBody {
    fn account_approval_input(&self) -> Option<(&str, Vec<u8>)> {
        let Self::OperatorSign {
            id, payload_b64, ..
        } = self
        else {
            return None;
        };
        if !account_approval::is_machine_key(id) {
            return None;
        }
        // The signing applier still checks base64, after checking key eligibility.
        let payload = base64::engine::general_purpose::STANDARD
            .decode(payload_b64)
            .ok()?;
        Some((id, payload))
    }

    /// Advisory question derived from a public account-service transcript, never caller copy.
    pub fn account_approval_summary(&self) -> Option<String> {
        let (id, payload) = self.account_approval_input()?;
        let text = account_approval::decode(id, &payload).ok()??;
        Some(text.summary())
    }

    /// Capture the exact payload and key incarnation before showing the question.
    pub fn plan_account_approval(
        &self,
        store: &EncryptedStore,
    ) -> Result<Option<AccountApprovalPlan>, StoreOpError> {
        let Some((id, payload)) = self.account_approval_input() else {
            return Ok(None);
        };
        if !account_approval::is_candidate(id, &payload) {
            return Ok(None);
        }
        let key = operator_signing_snapshot(store, id, None)?;
        let Some(text) = account_approval::decode(id, &payload)? else {
            return Ok(None);
        };
        Ok(Some(AccountApprovalPlan::new(
            id,
            key.record.record_version,
            key.incarnation,
            &payload,
            text,
        )))
    }

    pub fn flow_pin_replacement(&self) -> Option<(&str, &VaultRecord)> {
        match self {
            Self::Store {
                id,
                record,
                mode: StoreMode::ReplaceUnconditional | StoreMode::ReplaceCas { .. },
                ..
            }
            | Self::StoreWithIdentityPolicy { id, record, .. } => Some((id, record)),
            _ => None,
        }
    }

    /// The id under which this op saves a credential that a caller supplied.
    fn deposited_id(&self) -> Option<&str> {
        match self {
            Self::Store { id, .. }
            | Self::StoreWithMediaChoice { id, .. }
            | Self::StoreWithCategories { id, .. }
            | Self::StoreWithIdentityPolicy { id, .. }
            | Self::GatewayCreate { id, .. } => Some(id),
            _ => None,
        }
    }

    /// Keep put validation ahead of the confirmation prompt. Preview has no material.
    pub fn validate_before_approval(&self) -> Result<(), StoreOpError> {
        self.validate_sync_items()?;
        self.validate_secret_put_form()?;
        if let Self::SecretPut(body) = self {
            EncryptedStore::prepare_admin_secret_put(body.clone())?;
        }
        Ok(())
    }

    pub fn validate_secret_put_form(&self) -> Result<(), StoreOpError> {
        if let Self::SecretPut(body) = self {
            body.validate_form().map_err(|_| {
                StoreOpError::Encode("invalid_params: programs_only requires v4, agent_api_key, and no scope fields or location".into())
            })?;
        }
        Ok(())
    }

    /// Return the name and the set field together so the CLI reads the right inventory
    /// before sending the same operation through either admin carrier.
    pub fn sync_change_target(&mut self) -> Option<SyncChangeTarget<'_>> {
        use AdminOpBody::*;
        match self {
            Store {
                v,
                id,
                mode,
                items,
                this_computer_only,
                ..
            } if (*this_computer_only != Some(true) || *v == ADMIN_OP_SCHEMA_V3)
                && !matches!(mode, StoreMode::Create) =>
            {
                Some(("credential", id, items))
            }
            StoreWithMediaChoice {
                id,
                mode,
                items,
                this_computer_only,
                ..
            } if *this_computer_only != Some(true) && !matches!(mode, StoreMode::Create) => {
                Some(("credential", id, items))
            }
            SetThisComputerOnly {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: id,
                this_computer_only: true,
                items,
                ..
            } => Some(("credential", id, items)),
            StoreWithIdentityPolicy { id, items, .. }
            | Remove { id, items, .. }
            | SetCategory {
                credential_id: id,
                items,
                ..
            }
            | SetProviders {
                credential_id: id,
                items,
                ..
            }
            | SetPlan {
                credential_id: id,
                items,
                ..
            }
            | SetChargeBasis {
                credential_id: id,
                items,
                ..
            } => Some(("credential", id, items)),
            SecretSetThisComputerOnly {
                name,
                this_computer_only: true,
                items,
                ..
            }
            | SecretDelete {
                name,
                items,
                computer: None,
                ..
            } => Some(("secret", name, items)),
            _ => None,
        }
    }

    pub fn validate_sync_items(&self) -> Result<(), StoreOpError> {
        use AdminOpBody::*;
        let items = match self {
            Store {
                v,
                this_computer_only: Some(true),
                items: Some(_),
                ..
            } if *v < ADMIN_OP_SCHEMA_V3 => {
                return Err(StoreOpError::Encode(
                    "invalid_params: a this-computer-only write cannot review sync items".into(),
                ));
            }
            StoreWithMediaChoice {
                this_computer_only: Some(true),
                items: Some(_),
                ..
            } => {
                return Err(StoreOpError::Encode(
                    "invalid_params: a this-computer-only write cannot review sync items".into(),
                ));
            }
            SetThisComputerOnly {
                v,
                this_computer_only,
                items: Some(_),
                ..
            } if *v != ADMIN_OP_SCHEMA_V2 || !*this_computer_only => {
                return Err(StoreOpError::Encode(
                    "invalid_params: only setting the mark with v2 reviews sync items".into(),
                ));
            }
            SecretSetThisComputerOnly {
                this_computer_only: false,
                items: Some(_),
                ..
            } => {
                return Err(StoreOpError::Encode(
                    "invalid_params: only setting the mark reviews sync items".into(),
                ));
            }
            Store { items, .. }
            | StoreWithMediaChoice { items, .. }
            | StoreWithIdentityPolicy { items, .. }
            | Remove { items, .. }
            | SetCategory { items, .. }
            | SetProviders { items, .. }
            | SetPlan { items, .. }
            | SetChargeBasis { items, .. }
            | SetThisComputerOnly { items, .. }
            | SecretSetThisComputerOnly { items, .. }
            | SecretDelete { items, .. } => items.as_deref(),
            _ => None,
        };
        if let SecretDelete {
            computer: Some(computer),
            ..
        } = self
        {
            if !crate::federation::valid_member_id(computer) {
                return Err(StoreOpError::Encode(
                    "invalid_params: invalid computer".into(),
                ));
            }
        }
        if items.is_some_and(|items| !crate::store::valid_sync_items(items)) {
            return Err(StoreOpError::Encode(
                "invalid_params: invalid sync items".into(),
            ));
        }
        Ok(())
    }

    /// The credential this operation keeps on this computer while deleting it from
    /// the person's other computers: setting the mark with the v2 setter, or a v3
    /// `admin.store` replacement that sets it. Earlier versions set the mark without
    /// touching other computers and refuse once the key may have synced.
    pub fn keeps_only_here(&self) -> Option<&str> {
        match self {
            Self::SetThisComputerOnly {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id,
                this_computer_only: true,
                ..
            } => Some(credential_id),
            Self::Store {
                v: ADMIN_OP_SCHEMA_V3,
                id,
                mode,
                this_computer_only: Some(true),
                ..
            } if !matches!(mode, StoreMode::Create) => Some(id),
            _ => None,
        }
    }

    /// The agent secret this operation keeps on this computer while deleting it from
    /// the person's other computers: setting the mark with the secret setter.
    pub fn keeps_secret_only_here(&self) -> Option<&str> {
        match self {
            Self::SecretSetThisComputerOnly {
                name,
                this_computer_only: true,
                ..
            } => Some(name),
            _ => None,
        }
    }

    /// Whether this saves a secret whose rule names a port or an IP address, which needs
    /// Approvals to declare that it can show one.
    pub fn saves_port_or_address(&self) -> bool {
        let Self::SecretPut(body) = self else {
            return false;
        };
        body.clone()
            .scope_and_material()
            .is_ok_and(|(scope, _)| scope.names_port_or_address())
    }
}

pub type SyncChangeTarget<'a> = (
    &'static str,
    &'a str,
    &'a mut Option<Vec<crate::store::SyncResolveCandidate>>,
);

fn import_provider_defaults(id: &str, op: AuditOp) -> Vec<String> {
    if op != AuditOp::Import {
        return Vec::new();
    }
    crate::catalog::default_provider_ids(id)
        .iter()
        .map(|id| id.to_string())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn apply_store(
    store: &EncryptedStore,
    id: &str,
    record: &VaultRecord,
    ctx: AuditCtx<'_>,
    mode: StoreMode,
    media: Option<bool>,
    approval: ApprovalGuard<'_>,
    items: Option<&[crate::store::SyncResolveCandidate]>,
    this_computer_only: bool,
    keeps_only_here: bool,
    deposit_identity: &mut Option<crate::record::RecordIdentity>,
) -> Result<serde_json::Value, StoreOpError> {
    crate::store::refuse_token_key_deposit(id, record.kind)?;
    crate::store::validate_deposit_credential_id(id)?;
    let mut reply = serde_json::json!({"stored": true});
    let review = if keeps_only_here {
        crate::store::SyncChangeReview::KeepOnlyHere(items)
    } else if this_computer_only {
        crate::store::SyncChangeReview::MarkThisComputerOnly
    } else {
        crate::store::SyncChangeReview::Person(items)
    };
    match mode {
        StoreMode::Create => {
            let (identity, media_dropped) = store.create_admin_audited_with_identity(
                id,
                record,
                ctx,
                media,
                approval,
                this_computer_only,
            )?;
            *deposit_identity = Some(identity);
            if media_dropped {
                return Ok(serde_json::json!({"stored": true, "media_dropped": true}));
            }
        }
        StoreMode::ReplaceUnconditional => {
            let (identity, pins) = store.overwrite_audited_with_identity(
                id,
                record,
                true,
                ctx,
                approval,
                review,
                &import_provider_defaults(id, ctx.op),
                crate::store::LoginReplacement {
                    import_asks: true,
                    ..Default::default()
                },
            )?;
            *deposit_identity = Some(identity);
            pins.report(&mut reply);
        }
        StoreMode::ReplaceCas { expected_hash_hex } => {
            let expected = decode_hash32(&expected_hash_hex)
                .ok_or_else(|| StoreOpError::Encode("bad expected hash hex".into()))?;
            store
                .overwrite_cas_audited_approved(id, record, &expected, ctx, approval, review)?
                .report(&mut reply);
        }
    }
    Ok(reply)
}

fn apply_inner(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
    deposit_identity: &mut Option<crate::record::RecordIdentity>,
    runtime: ApplyRuntime<'_>,
) -> Result<serde_json::Value, StoreOpError> {
    let deposited = op.deposited_id().map(str::to_owned);
    apply_op(store, op, actor, context, deposit_identity, runtime).map_err(
        |error| match deposited {
            Some(id) => store.name_shared_copy(&id, error),
            None => error,
        },
    )
}

fn operator_signing_snapshot(
    store: &EncryptedStore,
    id: &str,
    confirmed: Option<&AccountApprovalPlan>,
) -> Result<crate::store::StoredRead, StoreOpError> {
    let refusal = || StoreOpError::Encode("key is not marked for operator signing".into());
    let snapshot = match store.get_with_stale_pending_and_digest(id) {
        Ok(record) => record,
        Err(StoreOpError::NotFound) if confirmed.is_some() => {
            return Err(StoreOpError::ApprovalStale);
        }
        Err(StoreOpError::NotFound) => return Err(refusal()),
        Err(e) => return Err(e),
    };
    let record = &snapshot.record;
    if confirmed
        .is_some_and(|plan| !plan.matches_key(id, (record.record_version, &snapshot.incarnation)))
    {
        return Err(StoreOpError::ApprovalStale);
    }
    if record.kind != CredentialKind::SigningKey || !record.operator_sign {
        return Err(refusal());
    }
    Ok(snapshot)
}

fn apply_op(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    context: ApprovalContext<'_>,
    deposit_identity: &mut Option<crate::record::RecordIdentity>,
    runtime: ApplyRuntime<'_>,
) -> Result<serde_json::Value, StoreOpError> {
    let ApplyRuntime {
        machine,
        fence,
        terminal,
        account_approval,
    } = runtime;
    op.validate_secret_put_form()?;
    if !op.has_valid_schema_version() {
        return Err(StoreOpError::Encode(format!(
            "unsupported admin op schema version/variant pairing {}",
            op.schema_version()
        )));
    }
    op.check_store_mode()?;
    op.check_managed_credential()?;
    // The federation ops that need an awaited outbound call (a peer key lookup, a home
    // fetch, a delivery) cannot run here: `apply` is synchronous and runs wherever a
    // caller holds the write lease, including the offline CLI. They are dispatched by
    // the daemon's federation path instead, and this refusal sits before any match arm
    // that could write, so the offline path can never run one half-way.
    if op.requires_daemon() {
        return Err(requires_daemon_refusal(&op));
    }
    op.validate_sync_items()?;
    let allowance = op.charge_allowance()?;
    if matches!(context, ApprovalContext::Offline) {
        op.validate_before_approval()?;
    }
    let checked_op = (!matches!(context, ApprovalContext::Exempt)
        && op.widening_class() != WideningClass::Never)
        .then(|| op.clone());
    let approval = checked_op
        .as_ref()
        .map_or(ApprovalGuard::EXEMPT, |op| {
            ApprovalGuard::for_op(op, context)
        })
        .with_terminal_history(terminal.then_some(crate::store::terminal_history::Press {
            // Direct admission supplies effects only after the vault checked the person
            // for this operation. An empty plan and an offline lease are not checks.
            verified: matches!(context, ApprovalContext::Confirmed { effects, .. } if !effects.is_empty()),
        }));
    let keeps_only_here = op.keeps_only_here().is_some();
    match op {
        AdminOpBody::ApprovalPreview { .. } => Err(StoreOpError::Encode(
            "invalid_params: approval preview is only available on the live admin route".into(),
        )),
        AdminOpBody::PolicyRootShow { .. } => store.show_policy_root_admin(),
        AdminOpBody::SigningPublicKey { id, .. } => {
            Ok(serde_json::json!(store.signing_public_key(&id)?))
        }
        AdminOpBody::GitHubAppManifestPrepare { agent, .. } => {
            store.prepare_github_app_manifest(&agent, machine)
        }
        AdminOpBody::SshKeyAgentAllow { id, targets, .. } => {
            let enrollment = store.set_agent_ssh_audited_approved(
                &id,
                Some(crate::record::AgentSsh { targets }),
                actor,
                approval,
            )?;
            Ok(serde_json::json!({"targets": enrollment.map(|e| e.targets).unwrap_or_default()}))
        }
        AdminOpBody::SshKeyAgentDeny { id, .. } => {
            store.set_agent_ssh_audited(&id, None, actor)?;
            Ok(serde_json::json!({"targets": []}))
        }
        AdminOpBody::SecretSwitchStatus(_) => store.secret_switch_status_admin(),
        AdminOpBody::ProviderSet {
            v,
            service,
            categories,
            provider_ids,
            hosts,
            auth_header,
            auth_scheme,
            fusiform_provider_id,
        } => {
            let settings = if v == ADMIN_OP_SCHEMA_V3 {
                let hosts = hosts
                    .filter(|value| !value.is_null())
                    .unwrap_or_else(|| serde_json::json!([]));
                let value = serde_json::json!({"hosts": hosts, "auth_header": auth_header,
                    "auth_scheme": auth_scheme, "fusiform_provider_id": fusiform_provider_id});
                Some(
                    serde_json::from_value::<crate::store::RegisteredProviderSettings>(
                        value.clone(),
                    )
                    .map_err(|error| {
                        StoreOpError::Encode(format!("invalid provider settings {value}: {error}"))
                    })?,
                )
            } else {
                None
            };
            let changed = store.set_registered_provider_settings_audited_approved(
                &service,
                &categories,
                &provider_ids,
                settings.as_ref(),
                AuditCtx::route_admin(AuditOp::ProviderSet, actor),
                approval,
            )?;
            Ok(serde_json::json!({"changed": changed}))
        }
        AdminOpBody::ProviderRemove { service, .. } => {
            let changed = store.remove_registered_provider_audited_approved(
                &service,
                AuditCtx::route_admin(AuditOp::ProviderRemove, actor),
                approval,
            )?;
            Ok(serde_json::json!({"changed": changed}))
        }
        AdminOpBody::OperatorSign {
            id, payload_b64, ..
        } => {
            let snapshot = operator_signing_snapshot(store, &id, account_approval)?;
            let record = snapshot.record;
            let payload = base64::engine::general_purpose::STANDARD
                .decode(&payload_b64)
                .map_err(|_| StoreOpError::Encode("payload is not valid base64".into()))?;
            crate::signing::validate_signing_input(&id, &payload)
                .map_err(|reason| StoreOpError::Encode(format!("invalid_params: {reason}")))?;
            if payload.len() > MAX_OPERATOR_SIGN_PAYLOAD {
                return Err(StoreOpError::Encode(
                    "payload exceeds the 64 KiB operator signing cap".into(),
                ));
            }
            let needs_approval = crate::account_approval::decode(&id, &payload)?.is_some();
            match (needs_approval, account_approval) {
                (true, None) if matches!(context, ApprovalContext::Offline) => {
                    return Err(StoreOpError::ApprovalRequiresVault);
                }
                (true, None) | (false, Some(_)) => return Err(StoreOpError::ApprovalStale),
                _ => {}
            }
            let corrupt = || StoreOpError::Corrupt("unusable signing key".into());
            let pem = std::str::from_utf8(record.payload.expose()).map_err(|_| corrupt())?;
            let prepared = crate::signing::prepare_ed25519(pem, &payload).map_err(|e| match e {
                crate::signing::SignError::TooLarge { .. } => StoreOpError::Encode(e.to_string()),
                crate::signing::SignError::UnusableKey(_) => corrupt(),
            })?;
            let public = crate::signing::public_key_ed25519(pem).map_err(|_| corrupt())?;
            // Operator permission always requires durable history, even if a record
            // was stored without the separate bus-signature audit opt-in.
            // The returned seq backs the signature an operator script shows.
            let audit_entry = store.append_operator_signature_audit(
                &id,
                (record.record_version, &snapshot.incarnation),
                &payload,
                actor,
                account_approval,
            )?;
            let signature = prepared.sign();
            let signature_bytes = base64::engine::general_purpose::STANDARD
                .decode(&signature.signature_b64)
                .expect("signing produces valid base64");
            let signature_hex: String =
                signature_bytes.iter().map(|b| format!("{b:02x}")).collect();
            Ok(serde_json::json!({
                "key_id": signature.key_id,
                "public_key_hex": public.public_key_hex,
                "signature_hex": signature_hex,
                "audit_seq": audit_entry.seq,
            }))
        }
        AdminOpBody::EnrollApprove {
            request_id,
            final_name,
            keep_grants,
            display_name,
            grant_requested,
            ..
        } => {
            let (enrollment_id, display_name) = store
                .approve_enrollment_with_requested_grants_approved(
                    &request_id,
                    &final_name,
                    keep_grants,
                    display_name.as_deref(),
                    grant_requested,
                    actor,
                    approval,
                )?;
            Ok(enrollment_approve_result(
                &enrollment_id,
                &final_name,
                display_name.as_deref(),
            ))
        }
        AdminOpBody::EnrollLabel {
            name, display_name, ..
        } => {
            let changed = store.label_enrollment(&name, display_name.as_deref(), actor)?;
            Ok(serde_json::json!({
                "name": name,
                "display_name": display_name.map(|label| label.trim().to_string()),
                "changed": changed,
            }))
        }
        AdminOpBody::EnrollDeny { request_id, .. } => {
            store.deny_enrollment(&request_id, actor)?;
            Ok(serde_json::json!({ "denied": true }))
        }
        AdminOpBody::EnrollRevoke { name, .. } => {
            let removed_grants: Vec<serde_json::Value> = store
                .revoke_enrollment_with_history(&name, actor, approval.terminal_history())?
                .iter()
                .map(|grant| {
                    serde_json::json!({
                        "principal_kind": grant.principal_kind,
                        "principal_id": grant.principal_id,
                        "selector_kind": grant.selector_kind.as_str(),
                        "credential_prefix": grant.selector,
                        "operation": grant.operation.as_str(),
                        "created_at_ms": grant.created_at_ms,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "revoked": true, "removed_grants": removed_grants }))
        }
        AdminOpBody::EnrollReissue { name, .. } => {
            let rotation = store.reissue_enrollment_approved(&name, actor, approval)?;
            // THE ONE ADMIN REPLY THAT CARRIES BEARER MATERIAL. The generation rides
            // beside it so the operator can tell the consumer which incarnation they
            // now hold, and so a forensic reader can date a spend to one side of the
            // rotation rather than seeing one undifferentiated name.
            Ok(serde_json::json!({
                "token": rotation.token,
                "token_generation": rotation.token_generation,
            }))
        }
        AdminOpBody::Approval {
            credential_id,
            artifact_sha256,
            approver,
            ..
        } => {
            if artifact_sha256.len() != 64
                || !artifact_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(StoreOpError::Encode(
                    "artifact_sha256 must be exactly 64 lowercase hex characters".into(),
                ));
            }
            if store.get(&credential_id)?.kind != CredentialKind::SigningKey {
                return Err(StoreOpError::Encode(
                    "approval requires a signing key".into(),
                ));
            }
            // Keep the authenticated origin and namespace the human label so it cannot
            // impersonate a vault-owned actor. The hash remains the artifact commitment.
            let ctx = AuditCtx::route_admin(AuditOp::Approval, actor);
            store.append_audit_approved(
                &AuditRecord {
                    op: ctx.op,
                    credential_id: Some(credential_id.clone()),
                    payload_hash: Some(artifact_sha256.clone()),
                    actor: format!("{}/approver:{}", ctx.actor, approver),
                    alarm: ctx.alarm,
                },
                approval,
            )?;
            Ok(serde_json::json!({
                "approved": artifact_sha256,
                "credential_id": credential_id,
                "approver": approver,
            }))
        }
        AdminOpBody::GatewayCreate {
            id,
            record,
            audit_op,
            base_url,
            auth_header,
            auth_scheme,
            headers,
            provider_ids,
            this_computer_only,
            ..
        } => {
            let settings = crate::gateway::GatewaySettings {
                base_url,
                auth: crate::gateway::GatewayAuth {
                    header: auth_header,
                    scheme: auth_scheme,
                },
                headers,
            };
            store.gateway_create_with_local_mark(
                &id,
                &record,
                &settings,
                &provider_ids,
                AuditCtx::route_admin(audit_op.to_audit_op(), actor),
                approval,
                this_computer_only.unwrap_or(false),
            )?;
            Ok(serde_json::json!({ "stored": true }))
        }
        AdminOpBody::StoreWithMediaChoice {
            id,
            record,
            audit_op,
            mode,
            media,
            items,
            this_computer_only,
            ..
        } => apply_store(
            store,
            &id,
            &record,
            AuditCtx::route_admin(audit_op.to_audit_op(), actor),
            mode,
            Some(media),
            approval,
            items.as_deref(),
            this_computer_only.unwrap_or(false),
            false,
            deposit_identity,
        ),
        AdminOpBody::Store {
            id,
            record,
            audit_op,
            mode,
            items,
            this_computer_only,
            ..
        } => apply_store(
            store,
            &id,
            &record,
            AuditCtx::route_admin(audit_op.to_audit_op(), actor),
            mode,
            None,
            approval,
            items.as_deref(),
            this_computer_only.unwrap_or(false),
            keeps_only_here,
            deposit_identity,
        ),
        AdminOpBody::StoreWithCategories {
            id,
            record,
            categories,
            this_computer_only,
            ..
        } => {
            store.create_with_categories_audited(
                &id,
                &record,
                categories,
                actor,
                approval,
                this_computer_only.unwrap_or(false),
            )?;
            Ok(serde_json::json!({ "stored": true }))
        }
        AdminOpBody::StoreWithIdentityPolicy {
            id,
            record,
            audit_op,
            clear_identity,
            items,
            keep_granted_scopes,
            replace_account,
            ..
        } => {
            crate::store::refuse_token_key_deposit(&id, record.kind)?;
            crate::store::validate_deposit_credential_id(&id)?;
            let ctx = AuditCtx::route_admin(audit_op.to_audit_op(), actor);
            let (identity, pins) = store.overwrite_audited_with_identity(
                &id,
                &record,
                !clear_identity,
                ctx,
                approval,
                crate::store::SyncChangeReview::Person(items.as_deref()),
                &import_provider_defaults(&id, ctx.op),
                crate::store::LoginReplacement {
                    keep_granted_scopes: keep_granted_scopes == Some(true),
                    replace_account: replace_account == Some(true),
                    import_asks: true,
                },
            )?;
            *deposit_identity = Some(identity);
            let mut reply = serde_json::json!({"stored": true});
            pins.report(&mut reply);
            Ok(reply)
        }
        AdminOpBody::SetThisComputerOnly {
            credential_id,
            this_computer_only,
            incarnation,
            items,
            ..
        } => {
            let row = crate::store::ReviewedRow {
                incarnation: incarnation.as_deref(),
                fence,
            };
            if keeps_only_here {
                store.keep_on_this_computer_only_approved(
                    &credential_id,
                    row,
                    items.as_deref(),
                    actor,
                    approval,
                )?;
            } else {
                store.set_this_computer_only_approved(
                    &credential_id,
                    row,
                    this_computer_only,
                    actor,
                    approval,
                )?;
            }
            Ok(serde_json::json!({"this_computer_only": this_computer_only}))
        }
        AdminOpBody::SetIdentity { id, identity, .. } => {
            store.set_identity_audited(
                &id,
                identity,
                AuditCtx::route_admin(AuditOp::SetIdentity, actor),
            )?;
            Ok(serde_json::json!({ "identity_updated": true }))
        }
        AdminOpBody::Invalidate { id, .. } => {
            let ctx = AuditCtx::route_admin(AuditOp::Invalidate, actor);
            let outcome = store.invalidate_and_revoke_all_audited(&id, ctx)?;
            // `state_changed` rides the wire so the CLI can tell an operator whether
            // this call did anything. `handles_revoked` alone cannot: a credential
            // with no handles reports zero whether it was live or already dead.
            Ok(serde_json::json!({
                "handles_revoked": outcome.handles_revoked,
                "state_changed": outcome.state_changed,
                "intent_cleared": outcome.intent_cleared,
            }))
        }
        AdminOpBody::Logout { id, .. } => {
            // Keep the established `invalidate` audit label. Historic rows are
            // intentionally not reclassified, and the current lifecycle state carries
            // the operator's retirement intent without changing that chain vocabulary.
            let ctx = AuditCtx::route_admin(AuditOp::Invalidate, actor);
            let outcome = store.retire_and_revoke_all_fenced(&id, ctx, fence)?;
            Ok(serde_json::json!({
                "handles_revoked": outcome.handles_revoked,
                "state_changed": outcome.state_changed,
                "intent_cleared": outcome.intent_cleared,
            }))
        }
        AdminOpBody::Reactivate { id, .. } => {
            let ctx = AuditCtx::route_admin(AuditOp::Reactivate, actor);
            let state_changed = store.reactivate_audited_approved(&id, ctx, approval, fence)?;
            // `state_changed` rides the wire for the same reason it does on invalidate:
            // without it, a no-op (already active, or corrupt and refused) is
            // indistinguishable from a real repair, and an operator would read success
            // as "the credential is back" when nothing happened.
            Ok(serde_json::json!({ "state_changed": state_changed }))
        }
        AdminOpBody::Remove { id, items, .. } => {
            let ctx = AuditCtx::route_admin(AuditOp::Remove, actor);
            let removed = store.remove_audited_with_review(
                &id,
                ctx,
                crate::store::SyncChangeReview::Person(items.as_deref()),
                fence,
            );
            let handles_deleted = match removed {
                // `ck auth remove` also takes an id away that is only listed as lost.
                Err(StoreOpError::NotFound) if store.drop_lost_login(&id)? => {
                    return Ok(serde_json::json!({
                        "removed": true, "handles_deleted": 0, "lost_login": true,
                    }));
                }
                removed => removed?,
            };
            // The count rides the wire so the CLI can tell an operator that live
            // capability handles just stopped resolving. Handles are bearer tokens
            // with no record of who holds them, so this is the only warning
            // available and it is only useful at the moment of the removal.
            Ok(serde_json::json!({
                "removed": true,
                "handles_deleted": handles_deleted,
            }))
        }
        AdminOpBody::MintHandle { id, .. } => {
            // A remote record has no local material for a handle to reach: its token is
            // fetched from its home on each read. Named, so the operator is not told the
            // id they can see in `remote list` does not exist.
            if store.remote_record(&id)?.is_some() {
                return Err(StoreOpError::Encode(format!(
                    "{REMOTE_RECORD_CODE}: {id} is a remote record served by its home vault; \
                     a capability handle cannot be minted for it"
                )));
            }
            // The credential must exist before a handle is minted for it (the handles
            // table has no FK, so this guard is the check). meta() is a no-decrypt
            // plaintext read, so it works on any lifecycle state.
            store.meta(&id)?;
            let handle = mint_handle().map_err(|e| StoreOpError::Encode(format!("csprng: {e}")))?;
            let ctx = AuditCtx::route_admin(AuditOp::MintHandle, actor);
            store.put_handle_hash_approved(&handle.hash, &id, ctx, approval)?;
            // The raw handle is returned ONCE here; only its hash is persisted.
            Ok(serde_json::json!({ "handle": handle.raw }))
        }
        AdminOpBody::RevokeHandle { handle, .. } => {
            let ctx = AuditCtx::route_admin(AuditOp::RevokeHandle, actor);
            // `revoked` stays for wire compatibility; `credential_id` is the new fact and
            // is null when nothing matched, which is the case an operator needs to see.
            let owner = store.revoke_handle(&handle, ctx)?;
            Ok(serde_json::json!({
                "revoked": owner.is_some(),
                "credential_id": owner,
            }))
        }
        AdminOpBody::RevokeHandleByHash { handle_hash, .. } => {
            let ctx = AuditCtx::route_admin(AuditOp::RevokeHandle, actor);
            let owner = store.revoke_handle_by_hash_audited(&handle_hash, ctx)?;
            Ok(serde_json::json!({
                "revoked": owner.is_some(),
                "credential_id": owner,
            }))
        }
        AdminOpBody::RevokeAllHandles { id, .. } => {
            let ctx = AuditCtx::route_admin(AuditOp::RevokeHandle, actor);
            let n = store.revoke_all_handles(&id, ctx)?;
            Ok(serde_json::json!({ "handles_revoked": n }))
        }
        AdminOpBody::GrantCreate { .. } | AdminOpBody::GrantRevoke { .. } => {
            Err(StoreOpError::Encode(
                "prefix grants were removed; use v2 exact or category grants".into(),
            ))
        }
        AdminOpBody::GrantCreateV2 {
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            ..
        } => store.grant_create_v2_approved(
            &principal_kind,
            &principal_id,
            selector_kind,
            &selector,
            operation,
            actor,
            approval,
        ),
        AdminOpBody::GrantRevokeV2 {
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            ..
        } => {
            if selector_kind == SelectorKind::Category
                && !crate::catalog::valid_category_name(&selector)
            {
                return Err(StoreOpError::InvalidCategoryName);
            }
            let stored_selector = selector;
            // The transfer key's fence answers before the store write, so a revoke on it
            // is refused by that name; the admitted announce read can still be revoked,
            // which the store's identical check allows.
            if selector_kind == SelectorKind::Exact {
                crate::federation::transfer_key_admits_grant(
                    &stored_selector,
                    &format!("{principal_kind}:{principal_id}"),
                    operation,
                )
                .map_err(|_| crate::federation::key_grant_refusal(&stored_selector))?;
            }
            let declared = declared_covers(
                store,
                &principal_kind,
                &principal_id,
                selector_kind,
                &stored_selector,
                operation,
            );
            match store.revoke_read_grant_with_history(
                &principal_kind,
                &principal_id,
                selector_kind,
                &stored_selector,
                operation,
                AuditCtx::route_admin(AuditOp::GrantRevoke, actor),
                approval.terminal_history(),
            ) {
                Err(StoreOpError::NotFound)
                    if principal_kind == "reserved"
                        && selector_kind == SelectorKind::Exact
                        && operation == GrantOperation::Read
                        && store.list_settings_ref_sets().is_ok_and(|listing| {
                            listing.rows.iter().any(|row| {
                                row.set.module_id() == principal_id
                                    && row.set.refs().contains(&stored_selector)
                            })
                        }) =>
                {
                    return Err(StoreOpError::SettingsGrant {
                        module_id: principal_id,
                    });
                }
                Err(StoreOpError::NotFound) if declared => {
                    return Err(StoreOpError::DeclaredGrant {
                        module_id: principal_id,
                    })
                }
                result => result?,
            }
            let mut result = serde_json::json!({ "grant_revoked": true });
            if declared {
                result["declared_still_listed"] = serde_json::json!(true);
            }
            Ok(result)
        }
        AdminOpBody::SetCategory {
            credential_id,
            mode,
            categories,
            items,
            ..
        } => {
            let changed = store.set_categories_audited_approved(
                &credential_id,
                mode,
                &categories,
                AuditCtx::route_admin(AuditOp::SetCategory, actor),
                approval,
                crate::store::SyncChangeReview::Person(items.as_deref()),
            )?;
            Ok(serde_json::json!({ "category_changed": changed }))
        }
        AdminOpBody::SetProviders {
            credential_id,
            mode,
            provider_ids,
            items,
            ..
        } => {
            let resulting = store.set_providers_audited_approved(
                &credential_id,
                mode,
                &provider_ids,
                AuditCtx::route_admin(AuditOp::SetProviders, actor),
                approval,
                crate::store::SyncChangeReview::Person(items.as_deref()),
            )?;
            Ok(serde_json::json!({ "provider_ids": resulting }))
        }
        AdminOpBody::SetPlan {
            credential_id,
            plan_tier,
            since_ms,
            items,
            ..
        } => {
            let since_ms = plan_since_ms(since_ms.as_ref())?;
            let resulting = store.set_plan_since_reviewed(
                &credential_id,
                plan_tier.as_deref(),
                since_ms,
                AuditCtx::route_admin(AuditOp::SetPlan, actor),
                crate::store::SyncChangeReview::Person(items.as_deref()),
                fence,
            )?;
            Ok(plan_reply(resulting.as_deref()))
        }
        AdminOpBody::SetChargeBasis {
            credential_id,
            incarnation,
            charge_basis,
            items,
            ..
        } => {
            store.set_charge_basis_approved(
                &credential_id,
                incarnation.as_deref(),
                (charge_basis, allowance.as_ref()),
                AuditCtx::route_admin(AuditOp::SetChargeBasis, actor),
                approval,
                (
                    crate::store::SyncChangeReview::Person(items.as_deref()),
                    fence,
                ),
            )?;
            Ok(charge_basis_reply(charge_basis, allowance.as_ref()))
        }
        AdminOpBody::ClearCondition { credential_id, .. } => {
            let cleared = store.clear_condition_fenced(
                &credential_id,
                AuditCtx::route_admin(AuditOp::ClearCondition, actor),
                fence,
            )?;
            Ok(serde_json::json!({ "cleared": cleared }))
        }
        AdminOpBody::LostLoginDrop { credential_id, .. } => {
            if !store.drop_lost_login(&credential_id)? {
                return Err(StoreOpError::NotFound);
            }
            Ok(serde_json::json!({ "dropped": true }))
        }
        AdminOpBody::SyncResolve {
            id,
            keep,
            candidates,
            ..
        } => {
            let candidates = candidates
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| crate::store::SyncResolve::invalid_params())?;
            store
                .resolve_sync_candidate(
                    &crate::store::SyncResolve {
                        id,
                        keep,
                        candidates,
                    },
                    actor,
                )
                .map_err(|error| match error {
                    StoreOpError::NotFound => {
                        StoreOpError::Encode("not_found: no live sync candidate".into())
                    }
                    error => error,
                })?;
            Ok(serde_json::json!({ "status": "resolved" }))
        }
        AdminOpBody::SyncClearCondition { peer, reason, .. } => {
            let cleared = store.clear_sync_condition(&peer, &reason, actor)?;
            Ok(serde_json::json!({ "cleared": cleared }))
        }
        AdminOpBody::Reclassify { force, .. } => {
            let changed = store.reclassify_audited_approved(
                force,
                AuditCtx::route_admin(AuditOp::SetCategory, actor),
                approval,
            )?;
            Ok(serde_json::json!({ "credentials_reclassified": changed }))
        }
        AdminOpBody::SecretBasicAuthSet { enabled, .. } => {
            let changed = store.set_secret_basic_auth_audited_approved(
                enabled,
                AuditCtx::route_admin(AuditOp::SecretBasicAuthSet, actor),
                approval,
            )?;
            Ok(serde_json::json!({"basic_auth": enabled, "changed": changed}))
        }
        AdminOpBody::SecretMultiHostSet { enabled, .. } => {
            let changed = store.set_secret_multi_host_audited_approved(
                enabled,
                AuditCtx::route_admin(AuditOp::SecretMultiHostSet, actor),
                approval,
            )?;
            Ok(serde_json::json!({"multi_host": enabled, "changed": changed}))
        }
        AdminOpBody::SecretPhoneGateSet { enabled, .. } => {
            let changed = store.set_secret_phone_mapping_audited_approved(
                enabled,
                AuditCtx::route_admin(AuditOp::SecretPhoneGateSet, actor),
                approval,
            )?;
            Ok(serde_json::json!({"phone_mapping": enabled, "changed": changed}))
        }
        AdminOpBody::SecretLocalProgramsSet { enabled, .. } => {
            let changed = store.set_secret_local_programs_audited_approved(
                enabled,
                AuditCtx::route_admin(AuditOp::SecretLocalProgramsSet, actor),
                approval,
            )?;
            Ok(serde_json::json!({"local_programs": enabled, "changed": changed}))
        }
        AdminOpBody::SecretDesktopConfirmSet { enabled, .. } => {
            let changed = store.set_secret_desktop_confirm_audited_approved(
                enabled,
                AuditCtx::route_admin(AuditOp::SecretDesktopConfirmSet, actor),
                approval,
            )?;
            Ok(serde_json::json!({"desktop_confirm": enabled, "changed": changed}))
        }
        AdminOpBody::SecretPut(body) => {
            store.secret_put_from_admin_body_approved(body, actor, approval)
        }
        AdminOpBody::SecretSetThisComputerOnly {
            name,
            this_computer_only,
            incarnation,
            items,
            ..
        } => {
            store.set_secret_this_computer_only_approved(
                &name,
                crate::store::ReviewedRow {
                    incarnation: incarnation.as_deref(),
                    fence,
                },
                this_computer_only,
                items.as_deref(),
                actor,
                approval,
            )?;
            Ok(serde_json::json!({"this_computer_only": this_computer_only}))
        }
        AdminOpBody::SecretDelete {
            name,
            computer: Some(computer),
            items,
            ..
        } => store.delete_other_computers_secret(&name, &computer, items.as_deref(), actor),
        AdminOpBody::SecretDelete { name, items, .. } => store.secret_operator_delete_reviewed(
            &name,
            actor,
            crate::store::SyncChangeReview::Person(items.as_deref()),
        ),
        AdminOpBody::ModuleSecretList { module, .. } => {
            let owner = module
                .as_deref()
                .map(ModuleSecretOwner::new)
                .transpose()
                .map_err(StoreOpError::ModuleSecret)?;
            let items = match owner {
                Some(owner) => store.list_module_secrets(&owner),
                None => store.list_all_module_secrets(),
            }
            .map_err(StoreOpError::ModuleSecret)?;
            let items: Vec<_> = items
                .into_iter()
                .map(|item| {
                    serde_json::json!({
                        "module": item.module_id, "name": item.name, "version": item.version,
                        "protected": item.protected, "state": item.state.as_str(),
                        "updated_at_ms": item.updated_at_ms,
                    })
                })
                .collect();
            Ok(serde_json::json!({"items": items}))
        }
        AdminOpBody::ModuleSecretDelete { module, name, .. } => {
            let owner = ModuleSecretOwner::new(&module).map_err(StoreOpError::ModuleSecret)?;
            validate_module_secret_name(&name).map_err(StoreOpError::ModuleSecret)?;
            store
                .delete_module_secret_as_operator(
                    &owner,
                    &name,
                    AuditCtx::route_admin(AuditOp::ModuleSecretDelete, actor),
                )
                .map_err(StoreOpError::ModuleSecret)?;
            Ok(serde_json::json!({"deleted": true}))
        }
        AdminOpBody::ModuleSecretMove { from, to, .. } => {
            let from = ModuleSecretOwner::new(&from).map_err(StoreOpError::ModuleSecret)?;
            let to = ModuleSecretOwner::new(&to).map_err(StoreOpError::ModuleSecret)?;
            let moved = store.move_module_secrets_approved(
                &from,
                &to,
                AuditCtx::route_admin(AuditOp::ModuleSecretMove, actor),
                approval,
            )?;
            Ok(serde_json::json!({"moved": moved}))
        }
        AdminOpBody::ModuleSecretPutBack { module, name, .. } => {
            let owner = ModuleSecretOwner::new(&module).map_err(StoreOpError::ModuleSecret)?;
            let set_aside = store.put_back_module_secret_approved(
                &owner,
                &name,
                AuditCtx::route_admin(AuditOp::ModuleSecretPutBack, actor),
                approval,
            )?;
            Ok(serde_json::json!({"set_aside": set_aside}))
        }
        AdminOpBody::SecretRevokeGrant {
            request: SecretRevokeGrantRequest::Plain { grant_id },
            ..
        } => {
            store.secret_operator_revoke_with_history(&grant_id, actor, approval.terminal_history())
        }
        op @ AdminOpBody::SecretRevokeGrant {
            request: SecretRevokeGrantRequest::Shown { .. },
            ..
        } => Err(requires_daemon_refusal(&op)),
        AdminOpBody::SecretHomeSet {
            home: home @ (SecretHomeTarget::ThisVault | SecretHomeTarget::Unset),
            ..
        } => {
            let wanted = match home {
                SecretHomeTarget::ThisVault => Some(crate::store::SECRET_HOME_SELF),
                _ => None,
            };
            let change = store.set_secret_home_audited(
                wanted,
                AuditCtx::route_admin(AuditOp::SecretHomeSet, actor),
            )?;
            Ok(serde_json::json!({ "home_member": change.stored, "changed": change.changed }))
        }
        AdminOpBody::FederationGateSet { enabled, .. } => {
            let changed = store.set_federation_member_mapping_audited_approved(
                enabled,
                AuditCtx::route_admin(AuditOp::FederationGateSet, actor),
                approval,
            )?;
            Ok(serde_json::json!({ "member_mapping": enabled, "changed": changed }))
        }
        // Refused above, before any write: these need the live daemon.
        op @ (AdminOpBody::GitHubAppRelaySlotOpen { .. }
        | AdminOpBody::RelayKey(_)
        | AdminOpBody::SecretEdit(_)
        | AdminOpBody::ModuleSecretSetAside { .. }
        | AdminOpBody::SecretSwitchDryRun(_)
        | AdminOpBody::SecretSwitchStart(_)
        | AdminOpBody::RecoveryPasskeyPhoneRequest { .. }
        | AdminOpBody::RecoveryPasskeyPhoneStatus { .. }
        | AdminOpBody::RecoveryKeyCreatePrepare { .. }
        | AdminOpBody::RecoveryPasswordFileCreate { .. }
        | AdminOpBody::RecoveryKeyCreateConfirm { .. }
        | AdminOpBody::RecoveryTransferStatus(_)
        | AdminOpBody::RecoveryTransferCancel(_)
        | AdminOpBody::RecoveryTransferStart(_)
        | AdminOpBody::GitHubAppCreateApprove { .. }
        | AdminOpBody::GitHubAppCreateComplete { .. }
        | AdminOpBody::GitHubAppInstallCheck { .. }
        | AdminOpBody::GitHubAppRelayRetry { .. }
        | AdminOpBody::GitHubAppWebhookRotate { .. }
        | AdminOpBody::FederationSelfSet { .. }
        | AdminOpBody::TransferInit { .. }
        | AdminOpBody::TransferSend { .. }
        | AdminOpBody::LoginMove { .. }
        | AdminOpBody::LoginMoveCancel { .. }
        | AdminOpBody::TransferResume { .. }
        | AdminOpBody::TransferAccept { .. }
        | AdminOpBody::RemoteAdd { .. }
        | AdminOpBody::MemberGrant { .. }
        | AdminOpBody::SecretHomeSet {
            home: SecretHomeTarget::Member(_),
            ..
        }) => Err(requires_daemon_refusal(&op)),
        AdminOpBody::TransferRecover { .. } => recover_transfer_key(store, actor, approval),
        AdminOpBody::TransferReceive { .. } => {
            store.expire_incoming_transfers(wall_now_ms())?;
            let pending: Vec<serde_json::Value> = store
                .list_incoming_transfers()?
                .into_iter()
                .filter(|row| row.state == crate::federation::IncomingTransferState::Pending)
                .map(|row| {
                    serde_json::json!({
                        "transfer_id": row.transfer_id,
                        "sender": row.sender_member,
                        "credential_id": row.credential_id,
                        "kind": row.kind,
                        "categories": row.categories,
                        "size_bytes": row.size_bytes,
                        "received_at_ms": row.received_at_ms,
                        "expires_at_ms": row.expires_at_ms,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "pending": pending }))
        }
        AdminOpBody::TransferReject {
            transfer_id, from, ..
        } => {
            crate::federation::check_member_id(&from)?;
            check_transfer_id(&transfer_id)?;
            let state = store.reject_incoming_transfer_audited(
                &from,
                &transfer_id,
                crate::federation::REJECT_BY_OPERATOR,
            )?;
            Ok(serde_json::json!({ "transfer_id": transfer_id, "state": state.as_str() }))
        }
        AdminOpBody::RemoteRemove { credential_id, .. } => {
            let removed = store.remote_remove_audited(&credential_id)?;
            Ok(serde_json::json!({
                "removed": true,
                "credential_id": removed.credential_id,
                "home": removed.home_member,
                "incarnation": removed.incarnation,
            }))
        }
        AdminOpBody::RemoteList { .. } => {
            let records: Vec<serde_json::Value> = store
                .list_remote_records()?
                .into_iter()
                .map(|record| {
                    serde_json::json!({
                        "credential_id": record.credential_id,
                        "home": record.home_member,
                        "source": record.source.as_str(),
                        "home_pairing_id": record.home_pairing_id,
                        "incarnation": record.incarnation,
                        "last_home_version": record.last_home_version,
                        "last_home_state": record.last_home_state.as_str(),
                        "last_home_error": record.last_home_error,
                        "last_fetch_outcome": record.last_fetch_outcome,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "remote_records": records }))
        }
        AdminOpBody::MemberRevoke {
            member,
            operation,
            selector,
            ..
        } => {
            store.revoke_member_grant_audited(&member, operation, &selector)?;
            Ok(serde_json::json!({ "revoked": true }))
        }
        AdminOpBody::MemberList { .. } => {
            let grants = store.list_member_grants()?;
            Ok(serde_json::json!({ "member_grants": grants }))
        }
        AdminOpBody::Status { .. } => {
            // Status health uses credential lifecycle columns. Each row's detected
            // subscription tier is read from its encrypted record and added to the
            // status result. This read neither quarantines unreadable rows nor writes an
            // audit entry.
            let inventory = store.credential_inventory_metadata()?;
            let grants = store.list_read_grants()?;
            let open_intents = store.list_intents()?.len();
            let mut result = status_result(
                &inventory.rows,
                &grants,
                open_intents,
                store.is_fenced_out(),
            );
            apply_failing_renewals(&mut result, store.failing_renewals()?.len());
            attach_sync_inventory(&mut result, &inventory.sync);
            let remote = store.remote_inventory()?;
            attach_remote_credentials(&mut result, &remote, &store.computer_names()?);
            if let Ok(hidden) = store.hidden_logins() {
                attach_hidden_logins(&mut result, &hidden);
            }
            attach_login_conditions(
                &mut result,
                &remote,
                |id, incarnation| store.credential_condition(id, incarnation),
                |id, incarnation| store.remote_record_condition(id, incarnation),
            )?;
            if let Ok(plans) = store.detected_plans() {
                attach_detected_plans(&mut result, &plans);
            }
            attach_declared_grants(
                &mut result,
                store
                    .list_declared_grant_sets()
                    .map_err(|error| error.to_string()),
            );
            attach_settings_grants(
                &mut result,
                store
                    .list_settings_ref_sets()
                    .map_err(|error| error.to_string()),
            );
            Ok(result)
        }
    }
}

/// The refusal code [`apply`] answers for an op that needs the running daemon's
/// outbound calls (see [`AdminOpBody::requires_daemon`]).
pub const FEDERATION_REQUIRES_DAEMON: &str = "federation_requires_daemon";

/// The refusal code for minting a capability handle on a remote record.
pub const REMOTE_RECORD_CODE: &str = "remote_record";

fn plan_since_ms(since_ms: Option<&serde_json::Value>) -> Result<Option<u64>, StoreOpError> {
    since_ms
        .map(|value| value.as_u64().ok_or(StoreOpError::InvalidPlanTier))
        .transpose()
}

fn plan_reply(plan_tier: Option<&str>) -> serde_json::Value {
    serde_json::json!({ "plan_tier": plan_tier })
}

fn charge_basis_reply(
    charge_basis: Option<ChargeBasis>,
    allowance: Option<&ChargeAllowance>,
) -> serde_json::Value {
    let mut reply = serde_json::json!({ "charge_basis": charge_basis });
    if let Some(allowance) = allowance {
        reply["allowance"] = serde_json::to_value(allowance).expect("serialize allowance strings");
    }
    reply
}

/// The reply that [`apply`] gives to a plan or charge label the row already has. `None` for a
/// label that would change the row, and for every other operation. It only reads, so a caller
/// can answer without asking a person first.
pub fn unchanged_label_reply(
    store: &EncryptedStore,
    op: &AdminOpBody,
) -> Result<Option<serde_json::Value>, StoreOpError> {
    match op {
        AdminOpBody::SetPlan {
            credential_id,
            plan_tier,
            since_ms,
            ..
        } => {
            let since_ms = plan_since_ms(since_ms.as_ref())?;
            let tier = plan_tier.as_deref();
            Ok(store
                .has_plan(credential_id, tier, since_ms)?
                .then(|| plan_reply(tier)))
        }
        AdminOpBody::SetChargeBasis {
            credential_id,
            charge_basis,
            ..
        } => {
            let allowance = op.charge_allowance()?;
            Ok(store
                .has_charge_setting(credential_id, *charge_basis, allowance.as_ref())?
                .then(|| charge_basis_reply(*charge_basis, allowance.as_ref())))
        }
        _ => Ok(None),
    }
}

fn requires_daemon_refusal(op: &AdminOpBody) -> StoreOpError {
    StoreOpError::Encode(format!(
        "{FEDERATION_REQUIRES_DAEMON}: {} needs the running daemon for its outbound \
         calls and cannot run against a leased store; run it with the daemon up \
         (--subc <connection-file>)",
        op.op_name()
    ))
}

/// A transfer id is 32 lowercase hex characters.
fn check_transfer_id(transfer_id: &str) -> Result<(), StoreOpError> {
    if crate::federation::is_lower_hex_16_bytes(transfer_id) {
        Ok(())
    } else {
        Err(StoreOpError::Encode(
            "invalid_params: a transfer id is 32 lowercase hex characters".into(),
        ))
    }
}

fn wall_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

/// `transfer init --replace`: a fresh transfer key in place of one found off `Active`,
/// settling every transfer sealed under the old key in the same transaction. The reply
/// lists those transfers so the operator can send each credential again.
fn recover_transfer_key(
    store: &EncryptedStore,
    actor: &str,
    approval: ApprovalGuard<'_>,
) -> Result<serde_json::Value, StoreOpError> {
    let pem = crate::kem::generate_key()
        .map_err(|e| StoreOpError::Encode(format!("transfer key generation failed: {e}")))?;
    let record =
        VaultRecord::new_static(CredentialKind::KemKey, "operator", pem.into_bytes(), None);
    let recovery = store.recover_vault_transfer_key_audited_approved(
        &record,
        AuditCtx::route_admin(AuditOp::Overwrite, actor),
        approval,
    )?;
    let rejected: Vec<serde_json::Value> = recovery
        .rejected_incoming
        .iter()
        .map(|row| {
            serde_json::json!({
                "transfer_id": row.transfer_id,
                "sender": row.sender_member,
                "credential_id": row.credential_id,
            })
        })
        .collect();
    let abandoned: Vec<serde_json::Value> = recovery
        .abandoned_outgoing
        .iter()
        .map(|row| {
            serde_json::json!({
                "transfer_id": row.transfer_id,
                "receiver": row.receiver_member,
                "credential_id": row.credential_id,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "replaced": true,
        "rejected_incoming": rejected,
        "abandoned_outgoing": abandoned,
    }))
}

pub(crate) fn enrollment_approve_result(
    enrollment_id: &str,
    final_name: &str,
    display_name: Option<&str>,
) -> serde_json::Value {
    // Only the consumer's poll, authenticated by its request secret, can collect the token.
    let mut reply = serde_json::json!({"enrollment_id": enrollment_id, "name": final_name});
    if let Some(name) = display_name {
        reply["display_name"] = serde_json::json!(name);
    }
    reply
}

fn declared_covers(
    store: &EncryptedStore,
    principal_kind: &str,
    principal_id: &str,
    selector_kind: SelectorKind,
    selector: &str,
    operation: GrantOperation,
) -> bool {
    principal_kind == "reserved"
        && store
            .list_declared_grant_sets()
            .is_ok_and(|listing| listing.covers(principal_id, selector_kind, selector, operation))
}

/// Add last-seen declaration inventory without changing any existing status field.
/// Unreadable inventory is advisory: it must not hide health or hand-made grants.
pub fn attach_declared_grants(
    result: &mut serde_json::Value,
    listing: Result<crate::store::DeclaredGrantListing, String>,
) {
    let listing = listing.unwrap_or_else(|_| crate::store::DeclaredGrantListing {
        incomplete: true,
        ..Default::default()
    });
    let rows: Vec<_> = listing
        .rows
        .iter()
        .flat_map(|row| {
            row.grants.grants().iter().map(|grant| {
                serde_json::json!({
                    "module_id": row.module_id,
                    "selector_kind": grant.selector_kind.as_str(),
                    "selector": grant.selector,
                    "operation": grant.operation.as_str(),
                    "first_seen_ms": row.first_seen_ms,
                })
            })
        })
        .collect();
    if !rows.is_empty() {
        result["declared_grants"] = serde_json::json!(rows);
    }
    if listing.incomplete {
        result["declared_grants_incomplete"] = serde_json::json!(true);
    }
}

/// Show the keys each module's approved settings named the last time it
/// connected. This is a record for the operator; what a connected module may
/// read comes from its current connection's approved settings, not this list.
pub fn attach_settings_grants(
    result: &mut serde_json::Value,
    listing: Result<crate::store::SettingsRefListing, String>,
) {
    let listing = listing.unwrap_or_else(|_| crate::store::SettingsRefListing {
        incomplete: true,
        ..Default::default()
    });
    let rows: Vec<_> = listing
        .rows
        .iter()
        .flat_map(|row| {
            row.set.refs().iter().map(|id| {
                serde_json::json!({
                    "module_id": row.set.module_id(),
                    "selector_kind": "exact",
                    "selector": id,
                    "operation": "read",
                    "first_seen_ms": row.seen_at_ms,
                    "source": "settings",
                })
            })
        })
        .collect();
    if !rows.is_empty() {
        result["settings_grants"] = serde_json::json!(rows);
    }
    if listing.incomplete {
        result["settings_grants_incomplete"] = serde_json::json!(true);
    }
}

/// Add the member-local remote inventory used by scoped listing and category coverage.
/// Keep it separate so local health totals and existing status fields are unchanged: a login
/// that ended on another computer is that computer's fault to report.
pub fn attach_remote_credentials(
    result: &mut serde_json::Value,
    inventory: &[crate::federation::RemoteInventoryRow],
    computers: &std::collections::BTreeMap<String, String>,
) {
    let rows: Vec<_> = inventory
        .iter()
        .map(|entry| {
            let record = &entry.record;
            let mut row = serde_json::json!({
                "id": record.credential_id,
                "categories": entry.categories,
                "state": record.last_home_state.as_str(),
                "home_computer": record.home_member,
            });
            if let Some(name) = computers.get(&record.home_member) {
                row["home_computer_name"] = serde_json::json!(name);
            }
            // The state alone doesn't say it: a home that refuses this computer leaves
            // `needs_reauth` too.
            if crate::shared_copy::needs_sign_in(record) {
                row["needs_sign_in"] = serde_json::json!(true);
            }
            row
        })
        .collect();
    result["remote_credentials"] = serde_json::json!(rows);
}

/// Say which logins of other computers a login here hides. The member is left out when there
/// are none.
pub fn attach_hidden_logins(result: &mut serde_json::Value, hidden: &[crate::store::HiddenLogin]) {
    if !hidden.is_empty() {
        result["hidden_logins"] = serde_json::json!(hidden);
    }
}

/// Add only conditions that still belong to the local or shared row's lifetime.
pub fn attach_login_conditions(
    result: &mut serde_json::Value,
    remote: &[crate::federation::RemoteInventoryRow],
    read_local: impl Fn(&str, &str) -> Result<Option<crate::store::Condition>, StoreOpError>,
    read_remote: impl Fn(&str, &str) -> Result<Option<crate::store::Condition>, StoreOpError>,
) -> Result<(), StoreOpError> {
    fn attach(row: &mut serde_json::Value, condition: Option<crate::store::Condition>) {
        if let Some(condition) = condition {
            let mut value = serde_json::json!({
                "reason": condition.reason,
                "since_ms": condition.since_ms,
            });
            if let Some(link) = condition.action_url {
                value["action_url"] = serde_json::json!(link);
            }
            row["condition"] = value;
        }
    }

    if let Some(rows) = result
        .get_mut("credentials")
        .and_then(serde_json::Value::as_array_mut)
    {
        for row in rows {
            if let (Some(id), Some(incarnation)) = (row["id"].as_str(), row["incarnation"].as_str())
            {
                let condition = read_local(id, incarnation)?;
                attach(row, condition);
            }
        }
    }
    if let Some(rows) = result
        .get_mut("remote_credentials")
        .and_then(serde_json::Value::as_array_mut)
    {
        for (row, entry) in rows.iter_mut().zip(remote) {
            let record = &entry.record;
            attach(
                row,
                read_remote(&record.credential_id, &record.incarnation)?,
            );
        }
    }
    Ok(())
}

/// Build the status report shared by the authenticated route and lease-free CLI fallback.
pub fn status_result(
    metas: &[(String, RecordMeta)],
    grants: &[ReadGrant],
    open_intents: usize,
    fenced_out: bool,
) -> serde_json::Value {
    let health = crate::health::VaultHealth::summarize(metas, open_intents, fenced_out);
    let now_ms = crate::store::now_ms();
    let credentials: Vec<serde_json::Value> = metas
        .iter()
        .map(|(id, m)| {
            let mut row = serde_json::json!({
                "id": id,
                "state": m.state_at(now_ms).as_str(),
                "record_version": m.record_version,
                "categories": m.categories,
                "provider_ids": m.provider_ids,
                "plan_tier": m.plan_tier,
                "incarnation": m.incarnation,
                "plan_tier_observed_at_ms": m.plan_tier_observed_at_ms,
                "plan_tier_since_ms": m.plan_tier_since_ms,
                "provider": crate::catalog::provider(id),
            });
            if let Some(ends_at_ms) = m.token_ends_at_ms {
                row["token_ends_at_ms"] = serde_json::json!(ends_at_ms);
            }
            if m.waiting_for_install {
                row["waiting_for_install"] = serde_json::json!(true);
            }
            if let Some(gateway) = &m.gateway {
                row["base_url"] = serde_json::json!(gateway.settings.base_url);
                row["headers"] = serde_json::json!(gateway
                    .settings
                    .headers
                    .iter()
                    .map(|header| (&header.name, &header.value))
                    .collect::<std::collections::BTreeMap<_, _>>());
            }
            row
        })
        .collect();
    // Both source lists are SQL-sorted, and the filter retains credential order.
    // Grants are ordered by principal, selector kind, selector, then operation so the
    // complete authority set is stable across repeated status reads. Stable covered-set
    // output makes a category assignment visible in a status diff.
    let read_grants: Vec<serde_json::Value> = grants
        .iter()
        .map(|grant| {
            let covered_credential_ids: Vec<&str> = metas
                .iter()
                .filter(|(id, meta)| match grant.selector_kind {
                    SelectorKind::Audience => false,
                    SelectorKind::Exact => id == &grant.selector,
                    SelectorKind::Category => meta
                        .categories
                        .iter()
                        .any(|category| grant.selector == category.as_str()),
                })
                .map(|(id, _)| id.as_str())
                .collect();
            serde_json::json!({
                "principal_kind": grant.principal_kind,
                "principal_id": grant.principal_id,
                "selector_kind": grant.selector_kind.as_str(),
                "credential_prefix": grant.selector,
                "operation": grant.operation.as_str(),
                "created_at_ms": grant.created_at_ms,
                "covered_credential_ids": covered_credential_ids,
            })
        })
        .collect();
    let mut result = serde_json::json!({
        "status": health.status.as_str(),
        "credentials_total": health.credentials_total,
        "active": health.active,
        "needs_reauth": health.needs_reauth,
        "retired": health.retired,
        "corrupt": health.corrupt,
        "needs_reauth_ids": health.needs_reauth_ids,
        "retired_ids": health.retired_ids,
        "corrupt_ids": health.corrupt_ids,
        "open_intents": health.open_intents,
        "fenced_out": health.fenced_out,
        "credentials": credentials,
        "read_grants": read_grants,
    });
    // Keep reports without an ending token unchanged for existing callers.
    if health.token_ends_soon > 0 {
        result["token_ends_soon"] = serde_json::json!(health.token_ends_soon);
        result["token_ends_soon_ids"] = serde_json::json!(health.token_ends_soon_ids);
    }
    result
}

/// A login that couldn't be renewed for more than a day makes a report `degraded`, as in
/// the health check. It never lowers `failing`.
pub fn apply_failing_renewals(result: &mut serde_json::Value, failing: usize) {
    if failing > 0 && result["status"] == "ok" {
        result["status"] = serde_json::json!("degraded");
    }
}

/// Attach live sync metadata from the credential snapshot, without values or digests.
pub fn attach_sync_inventory(
    result: &mut serde_json::Value,
    inventory: &std::collections::BTreeMap<String, crate::store::SyncRowInventory>,
) {
    if let Some(rows) = result["credentials"].as_array_mut() {
        for row in rows {
            if let Some(sync) = row["id"].as_str().and_then(|id| inventory.get(id)) {
                row["sync"] = serde_json::json!(sync.live);
                if let Some(conflict) = &sync.conflict {
                    row["sync_conflict"] = serde_json::json!(conflict);
                }
            }
        }
    }
}

/// Add each credential's detected plan to a status snapshot, but only when the plan was
/// read from the same `record_version` the snapshot row reports, so a row and its tier
/// always describe the same stored record.
pub fn attach_detected_plans(
    result: &mut serde_json::Value,
    plans: &crate::store::DetectedPlanListing,
) {
    if let Some(rows) = result["credentials"].as_array_mut() {
        for row in rows {
            let operator = row["plan_tier"].as_str().map(str::to_owned);
            let detected = row["id"]
                .as_str()
                .and_then(|id| plans.get(id))
                .filter(|(version, _, _)| Some(*version) == row["record_version"].as_u64());
            let (tier, source) =
                crate::plan_detection::effective_plan(operator, detected.map(|(_, plan, _)| plan));
            if source.as_deref() == Some("detected") {
                row["plan_tier_observed_at_ms"] =
                    serde_json::json!(detected.and_then(|(_, _, time)| *time));
            }
            row["plan_tier"] = serde_json::json!(tier);
            if let Some(source) = source {
                row["plan_tier_source"] = serde_json::json!(source);
            }
        }
    }
}

fn decode_hash32(s: &str) -> Option<[u8; 32]> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect();
    <[u8; 32]>::try_from(bytes?.as_slice()).ok()
}

/// The write mode for `admin.store`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoreMode {
    /// Create-only: fails if the id already exists.
    Create,
    /// Legacy unconditional overwrite. Its serialized shape remains frozen for old
    /// clients; identity-aware replacements use `admin.store_with_identity_policy`.
    ReplaceUnconditional,
    /// CAS overwrite gated on the current payload hash (lowercase hex).
    ReplaceCas { expected_hash_hex: String },
}

#[cfg(test)]
mod tests {
    #[test]
    fn secret_revoke_grant_wire_keeps_plain_bytes_and_requires_daemon_for_shown() {
        use super::*;

        let plain =
            r#"{"op":"admin.secret_revoke_grant","v":2,"grant_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}"#;
        let plain_op = serde_json::from_str::<AdminOpBody>(plain).unwrap();
        assert_eq!(serde_json::to_string(&plain_op).unwrap(), plain);
        assert!(!plain_op.requires_daemon());

        let shown_op = AdminOpBody::SecretRevokeGrant {
            v: ADMIN_OP_SCHEMA_V2,
            request: SecretRevokeGrantRequest::Shown {
                shown: ShownRevokeRequest {
                    grant_id: "ab".repeat(16),
                    computer: format!("fed-computer:{}", "cd".repeat(16)),
                    record_digest: "ef".repeat(32),
                },
            },
        };
        let body = serde_json::to_string(&shown_op).unwrap();
        let decoded = serde_json::from_str::<AdminOpBody>(&body).unwrap();
        assert!(decoded.has_valid_schema_version());
        assert!(decoded.requires_daemon());
        assert_eq!(decoded.widening_class(), WideningClass::Never);
        assert_eq!(serde_json::to_string(&decoded).unwrap(), body);

        // The old decoder required an outer ID. It could not turn the shown form
        // into a plain revoke, even though it ignored unknown fields.
        #[derive(Deserialize)]
        #[serde(tag = "op")]
        enum Legacy {
            #[serde(rename = "admin.secret_revoke_grant")]
            Revoke { v: u32, grant_id: String },
        }
        let Legacy::Revoke { v, grant_id } = serde_json::from_str(plain).unwrap();
        assert_eq!((v, grant_id.as_str()), (2, "01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert!(serde_json::from_str::<Legacy>(&body).is_err());
    }

    use super::*;
    use crate::record::CredentialKind;

    fn inventory_meta() -> RecordMeta {
        RecordMeta {
            own_client: None,
            mcp_granted_scopes: None,
            resource: None,
            incarnation: Some("fixture-incarnation".into()),
            plan_tier_observed_at_ms: None,
            plan_tier_since_ms: None,
            token_ends_at_ms: None,
            hidden_end_ms: None,
            refresh_adapter: None,
            waiting_for_install: false,
            record_version: 1,
            key_id_hex: "00".into(),
            state: crate::record::RecordState::Active,
            stale_pending: false,
            categories: vec!["llm-gateway".into()],
            created_by: Some("operator".into()),
            provider_ids: vec![],
            plan_tier: None,
            gateway: None,
        }
    }

    #[test]
    fn status_inventory_counts_token_ends_soon_in_deadline_order() {
        use crate::record::RecordState;

        let row = |id: &str, state, end| {
            (
                id.to_owned(),
                RecordMeta {
                    own_client: None,
                    mcp_granted_scopes: None,
                    resource: None,
                    state,
                    token_ends_at_ms: Some(end),
                    refresh_adapter: Some("anthropic".into()),
                    ..inventory_meta()
                },
            )
        };
        let result = status_result(
            &[
                row("oauth:anthropic:a", RecordState::Active, 1),
                row("oauth:anthropic:b", RecordState::Active, 0),
                row("oauth:anthropic:c", RecordState::Active, i64::MAX),
                row("oauth:anthropic:d", RecordState::NeedsReauth, 0),
            ],
            &[],
            0,
            false,
        );
        assert_eq!(result["status"], "degraded");
        assert_eq!(result["token_ends_soon"], 2);
        assert_eq!(
            result["token_ends_soon_ids"],
            serde_json::json!(["oauth:anthropic:b", "oauth:anthropic:a"])
        );
        assert_eq!(
            result["needs_reauth_ids"],
            serde_json::json!(["oauth:anthropic:d"])
        );
    }

    #[test]
    fn status_inventory_non_gateway_row_keeps_its_exact_bytes() {
        // Category membership alone must not add gateway fields to an ordinary key.
        let mut result =
            status_result(&[("apikey:custom".into(), inventory_meta())], &[], 0, false);
        assert!(result.get("token_ends_soon").is_none());
        assert!(result.get("token_ends_soon_ids").is_none());
        attach_login_conditions(&mut result, &[], |_, _| Ok(None), |_, _| unreachable!()).unwrap();
        assert_eq!(
            serde_json::to_string(&result["credentials"][0]).unwrap(),
            r#"{"categories":["llm-gateway"],"id":"apikey:custom","incarnation":"fixture-incarnation","plan_tier":null,"plan_tier_observed_at_ms":null,"plan_tier_since_ms":null,"provider":null,"provider_ids":[],"record_version":1,"state":"active"}"#
        );
    }

    #[test]
    fn status_inventory_gateway_fields_match_the_scoped_descriptor_shape() {
        use crate::gateway::{GatewayAuth, GatewayHeader, GatewaySettings};
        use crate::store::StoredGatewaySettings;

        for headers in [
            vec![],
            vec![
                GatewayHeader {
                    name: "x-a".into(),
                    value: "first".into(),
                },
                GatewayHeader {
                    name: "x-z".into(),
                    value: "last".into(),
                },
            ],
        ] {
            let mut meta = inventory_meta();
            meta.gateway = Some(StoredGatewaySettings {
                incarnation: "fixture-incarnation".into(),
                settings: GatewaySettings {
                    base_url: "http://[::1]:4000/v1".into(),
                    auth: GatewayAuth {
                        header: "authorization".into(),
                        scheme: "bearer".into(),
                    },
                    headers: headers.clone(),
                },
                host: "[::1]".into(),
                vendor: crate::catalog::ModelVendor::Anthropic,
            });
            let result = status_result(&[("apikey:anthropic-gw-acme".into(), meta)], &[], 0, false);
            let row = &result["credentials"][0];
            assert_eq!(row["base_url"], "http://[::1]:4000/v1");
            let expected = if headers.is_empty() {
                serde_json::json!({})
            } else {
                serde_json::json!({"x-a": "first", "x-z": "last"})
            };
            assert_eq!(row["headers"], expected);
            assert_eq!(
                row["headers"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                if headers.is_empty() {
                    vec![]
                } else {
                    vec!["x-a", "x-z"]
                }
            );
        }
    }

    /// A capability handle never reaches a `Debug` rendering.
    ///
    /// `RevokeHandle.handle` is the RAW `ckh_...` bearer -- `apply` hands it to
    /// `store.revoke_handle`, which hashes it there. Unlike an encrypted payload, a
    /// handle in a log needs no key and no vault access: whoever reads the line holds
    /// the credential it grants.
    ///
    /// Asserts the marker is present as well as the secret absent, so an impl that
    /// rendered nothing cannot pass.
    #[test]
    fn debug_never_renders_a_capability_handle() {
        let op = AdminOpBody::RevokeHandle {
            v: 1,
            handle: "ckh_LIVEBEARERTOKENVALUE".to_string(),
        };
        let rendered = format!("{op:?}");
        assert!(
            !rendered.contains("ckh_LIVEBEARERTOKENVALUE"),
            "a live capability handle rendered into Debug output: {rendered}"
        );
        assert!(
            rendered.contains("<redacted>"),
            "the redaction marker must be present, or an empty rendering would pass: \
             {rendered}"
        );
    }

    #[test]
    fn secret_put_legacy_bytes_omit_extended_fields_and_preserve_explicit_null() {
        let legacy = br#"{"op":"admin.secret_put","v":2,"kind":"agent_api_key","name":"key","host":"x.test","path_prefix":null,"location":"authorization_bearer","origin":null,"material_b64url":""}"#;
        let op: AdminOpBody = serde_json::from_slice(legacy).unwrap();
        assert_eq!(op.to_bytes().unwrap(), legacy);
        let mut extended: serde_json::Value = serde_json::from_slice(legacy).unwrap();
        extended["host"] = serde_json::Value::Null;
        extended["rules"] = serde_json::json!([{"host":"*.x.test"}]);
        let op: AdminOpBody = serde_json::from_value(extended.clone()).unwrap();
        assert_eq!(serde_json::to_value(op).unwrap(), extended);
        extended["rules"] = serde_json::Value::Null;
        let op: AdminOpBody = serde_json::from_value(extended).unwrap();
        let encoded = serde_json::to_value(op).unwrap();
        assert_eq!(encoded.get("rules"), Some(&serde_json::Value::Null));
        assert_eq!(encoded.get("origins"), None);
    }

    #[test]
    fn provider_set_extended_keys_preserve_presence_and_require_v3() {
        let legacy = br#"{"op":"admin.provider_set","v":2,"service":"custom","categories":[],"provider_ids":[]}"#;
        let op: AdminOpBody = serde_json::from_slice(legacy).unwrap();
        assert_eq!(op.to_bytes().unwrap(), legacy);
        assert!(op.has_valid_schema_version());
        for (key, value) in [
            ("hosts", serde_json::json!(["api.example.com"])),
            ("auth_header", serde_json::json!("x-api-key")),
            ("auth_scheme", serde_json::json!("raw")),
            ("fusiform_provider_id", serde_json::json!("custom")),
        ] {
            for value in [value, serde_json::Value::Null] {
                let mut body: serde_json::Value = serde_json::from_slice(legacy).unwrap();
                body[key] = value;
                let op: AdminOpBody = serde_json::from_value(body.clone()).unwrap();
                assert_eq!(serde_json::to_value(&op).unwrap(), body);
                assert_eq!(op.required_schema_version(), ADMIN_OP_SCHEMA_V3);
                assert!(!op.has_valid_schema_version(), "v2 must refuse {key}");
                body["v"] = serde_json::json!(3);
                let op: AdminOpBody = serde_json::from_value(body).unwrap();
                assert!(op.has_valid_schema_version());
            }
        }
        for version in [0, 1, 3, 4, u32::MAX] {
            let mut body: serde_json::Value = serde_json::from_slice(legacy).unwrap();
            body["v"] = serde_json::json!(version);
            let op: AdminOpBody = serde_json::from_value(body).unwrap();
            assert_eq!(op.has_valid_schema_version(), version == 3);
        }
    }

    #[test]
    fn debug_never_renders_agent_secret_material() {
        let op = AdminOpBody::SecretPut(SecretPutBody::legacy(
            2,
            crate::agent_secret::SecretPut {
                port: None,
                kind: "agent_api_key".into(),
                name: "billing-key".into(),
                host: Some("x.test".into()),
                path_prefix: Some("/v1".into()),
                location: Some("authorization_bearer".into()),
                origin: None,
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: "TUFURVJJQUwtQ0FOQVJZ".into(),
            },
            None,
        ));
        let rendered = format!("{op:?}");
        assert!(
            !rendered.contains("TUFURVJJQUwtQ0FOQVJZ"),
            "agent-secret material rendered into Debug output: {rendered}"
        );
        assert!(
            rendered.contains("<redacted>"),
            "the redaction marker must be present, or an empty rendering would pass: {rendered}"
        );
        // Scope metadata stays visible: an operator diagnosing a bad put needs to see
        // which host and location were named, and neither is material.
        assert!(rendered.contains("x.test"), "{rendered}");
        assert!(rendered.contains("/v1"), "{rendered}");
    }

    /// The boxed record inside `Store` is redacted transitively.
    ///
    /// Pins the delegation rather than assuming it: if `VaultRecord` ever went back to a
    /// derived `Debug`, this enum's careful impl would start leaking through a field it
    /// does not itself redact.
    #[test]
    fn debug_of_store_does_not_render_the_boxed_records_payload() {
        let record = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "operator",
            b"sk-INNER".to_vec(),
            None,
        );
        let op = AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: 1,
            id: "apikey:x".to_string(),
            record: Box::new(record),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::Create,
        };
        let rendered = format!("{op:?}");
        assert!(
            !rendered.contains("sk-INNER"),
            "the boxed record's payload rendered as text: {rendered}"
        );
        assert!(
            !rendered.contains("115, 107, 45, 73"),
            "the boxed record's payload rendered as bytes: {rendered}"
        );
    }

    /// Both grant-mutating ops carry the metadata-only `list` operation over the wire in
    /// its snake_case spelling, and re-encode it the same way.
    #[test]
    fn grant_create_and_revoke_accept_the_list_operation_on_the_wire() {
        for tag in ["admin.grant_create_v2", "admin.grant_revoke_v2"] {
            let wire = serde_json::json!({
                "op": tag,
                "v": ADMIN_OP_SCHEMA_V2,
                "principal_kind": "reserved",
                "principal_id": "router",
                "selector_kind": "category",
                "selector": "llm-provider",
                "operation": "list",
            });
            let decoded: AdminOpBody =
                serde_json::from_value(wire.clone()).unwrap_or_else(|e| panic!("{tag}: {e}"));
            let operation = match &decoded {
                AdminOpBody::GrantCreateV2 { operation, .. }
                | AdminOpBody::GrantRevokeV2 { operation, .. } => *operation,
                other => panic!("{tag} decoded as {other:?}"),
            };
            assert_eq!(operation, GrantOperation::List, "{tag}");
            assert_eq!(
                serde_json::to_value(&decoded).expect("encode"),
                wire,
                "{tag} re-encodes byte-compatibly"
            );
        }
    }

    #[test]
    fn round_trips_through_bytes() {
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "t", b"k".to_vec(), None);
        let op = AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "apikey:x".into(),
            record: Box::new(record),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::Create,
        };
        let bytes = op.to_bytes().unwrap();
        let back: AdminOpBody = serde_json::from_slice(&bytes).unwrap();
        // Re-serializing the decoded value yields the same bytes (serde is stable
        // for these types), which is what lets the module verify the caller's exact
        // bytes and then decode them.
        assert_eq!(back.to_bytes().unwrap(), bytes);
        assert_eq!(back.schema_version(), ADMIN_OP_SCHEMA_V1);
    }

    #[test]
    fn replacement_bytes_without_the_grant_check_stay_what_older_clients_send() {
        let legacy = br#"{"op":"admin.store_with_identity_policy","v":1,"id":"apikey:x","record":{"schema_version":1,"kind":"api_key","source":"t","record_version":1,"expires_at_ms":null,"refresh_adapter":null,"oauth":null,"payload":[107]},"audit_op":"login","clear_identity":false}"#;
        let mut op: AdminOpBody = serde_json::from_slice(legacy).unwrap();
        assert_eq!(op.to_bytes().unwrap(), legacy);
        let AdminOpBody::StoreWithIdentityPolicy {
            keep_granted_scopes,
            ..
        } = &mut op
        else {
            panic!("decoded as another op");
        };
        assert_eq!(*keep_granted_scopes, None);
        *keep_granted_scopes = Some(true);
        let mut asked: serde_json::Value = serde_json::from_slice(&op.to_bytes().unwrap()).unwrap();
        let member = asked.as_object_mut().unwrap().remove("keep_granted_scopes");
        assert_eq!(member, Some(serde_json::json!(true)));
        assert_eq!(
            asked,
            serde_json::from_slice::<serde_json::Value>(legacy).unwrap()
        );
        assert!(op.has_valid_schema_version());
    }

    #[test]
    fn op_discriminator_is_present_in_bytes() {
        let op = AdminOpBody::Invalidate {
            v: 1,
            id: "apikey:x".into(),
        };
        let s = String::from_utf8(op.to_bytes().unwrap()).unwrap();
        assert!(s.contains("\"op\":\"admin.invalidate\""));
    }

    #[test]
    fn legacy_create_store_bytes_remain_compatible() {
        let op = AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "apikey:x".into(),
            record: Box::new(VaultRecord::new_static(
                CredentialKind::ApiKey,
                "t",
                b"k".to_vec(),
                None,
            )),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::Create,
        };
        let legacy = br#"{"op":"admin.store","v":1,"id":"apikey:x","record":{"schema_version":1,"kind":"api_key","source":"t","record_version":1,"expires_at_ms":null,"refresh_adapter":null,"oauth":null,"payload":[107]},"audit_op":"put","mode":{"kind":"create"}}"#;
        assert_eq!(op.to_bytes().unwrap(), legacy);
    }

    #[test]
    fn legacy_unconditional_store_bytes_remain_compatible() {
        let op = AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: 1,
            id: "apikey:x".into(),
            record: Box::new(VaultRecord::new_static(
                CredentialKind::ApiKey,
                "t",
                b"k".to_vec(),
                None,
            )),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::ReplaceUnconditional,
        };
        assert_eq!(
            String::from_utf8(op.to_bytes().unwrap()).unwrap(),
            "{\"op\":\"admin.store\",\"v\":1,\"id\":\"apikey:x\",\"record\":{\"schema_version\":1,\"kind\":\"api_key\",\"source\":\"t\",\"record_version\":1,\"expires_at_ms\":null,\"refresh_adapter\":null,\"oauth\":null,\"payload\":[107]},\"audit_op\":\"put\",\"mode\":{\"kind\":\"replace_unconditional\"}}"
        );
    }

    #[test]
    fn identity_policy_store_op_round_trips() {
        let raw = b"{\"op\":\"admin.store_with_identity_policy\",\"v\":1,\"id\":\"apikey:x\",\"record\":{\"schema_version\":1,\"kind\":\"api_key\",\"source\":\"t\",\"record_version\":1,\"expires_at_ms\":null,\"refresh_adapter\":null,\"oauth\":null,\"payload\":[107]},\"audit_op\":\"put\",\"clear_identity\":false}";
        let op: AdminOpBody = serde_json::from_slice(raw).expect("new policy op decodes");
        assert_eq!(op.to_bytes().unwrap(), raw);
    }
}

#[cfg(test)]
mod admin_schema_v2_tests {
    use super::*;
    use crate::record::CredentialKind;

    fn record() -> Box<VaultRecord> {
        Box::new(VaultRecord::new_static(
            CredentialKind::ApiKey,
            "test",
            b"key".to_vec(),
            None,
        ))
    }

    #[test]
    fn recovery_admin_bodies_round_trip_as_v2_daemon_ops() {
        for raw in [
            r#"{"op":"recovery.key_create_prepare","v":2,"replace":true}"#,
            r#"{"op":"recovery.password_file_create","v":2,"password":"fixture"}"#,
            r#"{"op":"recovery.password_file_create","v":2,"password":"fixture","create_request_id":"00112233445566778899aabbccddeeff"}"#,
            r#"{"op":"recovery.key_create_confirm","v":2,"request_id":"00112233445566778899aabbccddeeff","recovery_key_id":"ffeeddccbbaa99887766554433221100"}"#,
        ] {
            let body: AdminOpBody = serde_json::from_str(raw).unwrap();
            assert!(body.to_bytes().unwrap() == raw.as_bytes());
            assert!(body.has_valid_schema_version());
            assert!(body.requires_daemon());
            assert!(!format!("{body:?}").contains("fixture"));

            for v in [ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V3] {
                let mut wrong_version: serde_json::Value = serde_json::from_str(raw).unwrap();
                wrong_version["v"] = v.into();
                let body: AdminOpBody = serde_json::from_value(wrong_version).unwrap();
                assert!(!body.has_valid_schema_version());
            }
        }
    }

    #[test]
    fn an_app_approval_id_is_optional_and_never_in_debug_output() {
        for raw in [
            r#"{"op":"admin.github_app_create_approve","v":1,"agent":"fixture"}"#,
            r#"{"op":"admin.github_app_create_complete","v":1,"code":"fixture","agent":"fixture"}"#,
            r#"{"op":"admin.github_app_create_complete","v":1,"code":"fixture","agent":"fixture","approval_id":"fixture"}"#,
        ] {
            let body: AdminOpBody = serde_json::from_str(raw).unwrap();
            assert!(body.to_bytes().unwrap() == raw.as_bytes());
            assert!(body.has_valid_schema_version());
            assert!(body.requires_daemon());
            assert!(!format!("{body:?}").contains("fixture"));
        }
    }

    #[test]
    fn recovery_admin_bodies_reject_unknown_members_and_explicit_null() {
        for raw in [
            r#"{"op":"recovery.key_create_prepare","v":2,"replace":true,"extra":false}"#,
            r#"{"op":"recovery.password_file_create","v":2,"password":"fixture","extra":false}"#,
            r#"{"op":"recovery.key_create_confirm","v":2,"request_id":"00112233445566778899aabbccddeeff","recovery_key_id":"ffeeddccbbaa99887766554433221100","extra":false}"#,
        ] {
            let error = serde_json::from_str::<AdminOpBody>(raw).unwrap_err();
            assert!(error.to_string().contains("unknown field `extra`"));
        }
        for raw in [
            r#"{"op":"recovery.key_create_prepare","v":2}"#,
            r#"{"op":"recovery.key_create_prepare","v":2,"replace":"false"}"#,
            r#"{"op":"recovery.password_file_create","v":2}"#,
            r#"{"op":"recovery.password_file_create","v":2,"password":false}"#,
            r#"{"op":"recovery.password_file_create","v":2,"password":"fixture","create_request_id":null}"#,
            r#"{"op":"recovery.key_create_confirm","v":2}"#,
            r#"{"op":"recovery.key_create_confirm","v":2,"request_id":false,"recovery_key_id":"ffeeddccbbaa99887766554433221100"}"#,
            r#"{"op":"recovery.key_create_confirm","v":2,"request_id":"00112233445566778899aabbccddeeff"}"#,
            r#"{"op":"recovery.key_create_confirm","v":2,"request_id":"00112233445566778899aabbccddeeff","recovery_key_id":false}"#,
            r#"{"op":"admin.secret_switch_dry_run","v":2}"#,
            r#"{"op":"admin.secret_switch_start","v":2,"confirmed_readers":"secret-vocabulary-v1"}"#,
            r#"{"op":"admin.secret_switch_start","v":2,"confirmed_readers":[],"yes":true}"#,
            r#"{"op":"admin.secret_switch_status","v":2,"confirmed_readers":[]}"#,
        ] {
            assert!(serde_json::from_str::<AdminOpBody>(raw).is_err());
        }
        // Legacy bodies still ignore unknown fields.
        assert!(serde_json::from_str::<AdminOpBody>(
            r#"{"op":"recovery.passkey_phone_request","v":2,"extra":false}"#,
        )
        .is_ok());
    }

    #[test]
    fn every_admin_variant_is_listed_in_version_and_lock_tables() {
        let v1 = ADMIN_OP_SCHEMA_V1;
        let v2 = ADMIN_OP_SCHEMA_V2;
        let variants: Vec<(&str, AdminOpBody, u32, Option<&str>)> = vec![
            (
                "RelayKey",
                AdminOpBody::RelayKey(RelayKeyArgs {
                    v: v1,
                    source: crate::store::RelaySource::Github,
                    action: RelayKeyAction::Status,
                }),
                v1,
                None,
            ),
            (
                "SigningPublicKey",
                AdminOpBody::SigningPublicKey {
                    v: v2,
                    id: "signing:bus:1".into(),
                },
                v2,
                None,
            ),
            (
                "SshKeyAgentAllow",
                AdminOpBody::SshKeyAgentAllow {
                    v: v2,
                    id: "signing:ssh".into(),
                    targets: vec![],
                },
                v2,
                Some("signing:ssh"),
            ),
            (
                "SshKeyAgentDeny",
                AdminOpBody::SshKeyAgentDeny {
                    v: v2,
                    id: "signing:ssh".into(),
                },
                v2,
                Some("signing:ssh"),
            ),
            (
                "SecretSwitchDryRun",
                AdminOpBody::SecretSwitchDryRun(SecretSwitchArgs {
                    v: v2,
                    confirmed_readers: Vec::new(),
                }),
                v2,
                None,
            ),
            (
                "SecretSwitchStatus",
                AdminOpBody::SecretSwitchStatus(SecretSwitchStatusArgs { v: v2 }),
                v2,
                None,
            ),
            (
                "SecretSwitchStart",
                AdminOpBody::SecretSwitchStart(SecretSwitchArgs {
                    v: v2,
                    confirmed_readers: Vec::new(),
                }),
                v2,
                None,
            ),
            (
                "OperatorSign",
                AdminOpBody::OperatorSign {
                    v: v1,
                    id: "id".into(),
                    payload_b64: "".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "Store",
                AdminOpBody::Store {
                    this_computer_only: None,
                    items: None,
                    v: v1,
                    id: "id".into(),
                    record: record(),
                    audit_op: AdminAuditOp::Put,
                    mode: StoreMode::Create,
                },
                v1,
                Some("id"),
            ),
            (
                "StoreWithMediaChoice",
                AdminOpBody::StoreWithMediaChoice {
                    this_computer_only: None,
                    items: None,
                    v: v2,
                    id: "id".into(),
                    record: record(),
                    audit_op: AdminAuditOp::Put,
                    mode: StoreMode::Create,
                    media: false,
                },
                v2,
                Some("id"),
            ),
            (
                "StoreWithCategories",
                AdminOpBody::StoreWithCategories {
                    this_computer_only: None,
                    v: v1,
                    id: "id".into(),
                    record: record(),
                    categories: vec!["fixture-category".into()],
                },
                v1,
                Some("id"),
            ),
            (
                "StoreWithIdentityPolicy",
                AdminOpBody::StoreWithIdentityPolicy {
                    items: None,
                    v: v1,
                    id: "id".into(),
                    record: record(),
                    audit_op: AdminAuditOp::Put,
                    clear_identity: false,
                    keep_granted_scopes: None,
                    replace_account: None,
                },
                v1,
                Some("id"),
            ),
            (
                "SetIdentity",
                AdminOpBody::SetIdentity {
                    v: v1,
                    id: "id".into(),
                    identity: RecordIdentity::default(),
                },
                v1,
                Some("id"),
            ),
            (
                "Invalidate",
                AdminOpBody::Invalidate {
                    v: v1,
                    id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "Logout",
                AdminOpBody::Logout {
                    v: v1,
                    id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "Reactivate",
                AdminOpBody::Reactivate {
                    v: v1,
                    id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "Remove",
                AdminOpBody::Remove {
                    items: None,
                    v: v1,
                    id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "MintHandle",
                AdminOpBody::MintHandle {
                    v: v1,
                    id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "RevokeHandle",
                AdminOpBody::RevokeHandle {
                    v: v1,
                    handle: "secret".into(),
                },
                v1,
                None,
            ),
            (
                "RevokeHandleByHash",
                AdminOpBody::RevokeHandleByHash {
                    v: v1,
                    handle_hash: "hash".into(),
                },
                v1,
                None,
            ),
            (
                "RevokeAllHandles",
                AdminOpBody::RevokeAllHandles {
                    v: v1,
                    id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "GrantCreate",
                AdminOpBody::GrantCreate {
                    v: v1,
                    principal_id: "p".into(),
                    credential_prefix: "a:".into(),
                    operation: GrantOperation::Read,
                },
                v1,
                None,
            ),
            (
                "GrantRevoke",
                AdminOpBody::GrantRevoke {
                    v: v1,
                    principal_id: "p".into(),
                    credential_prefix: "a:".into(),
                    operation: GrantOperation::Read,
                },
                v1,
                None,
            ),
            (
                "Approval",
                AdminOpBody::Approval {
                    v: v1,
                    credential_id: "id".into(),
                    artifact_sha256: "00".repeat(32),
                    approver: "operator".into(),
                },
                v1,
                Some("id"),
            ),
            ("Status", AdminOpBody::Status { v: v1 }, v1, None),
            (
                "ApprovalPreview",
                AdminOpBody::ApprovalPreview {
                    v: v2,
                    body: Box::new(AdminOpBody::Status { v: v1 }),
                },
                v2,
                None,
            ),
            (
                "GrantCreateV2",
                AdminOpBody::GrantCreateV2 {
                    v: v2,
                    principal_kind: "reserved".into(),
                    principal_id: "p".into(),
                    selector_kind: SelectorKind::Category,
                    selector: "llm-provider".into(),
                    operation: GrantOperation::Read,
                },
                v2,
                None,
            ),
            (
                "GrantRevokeV2",
                AdminOpBody::GrantRevokeV2 {
                    v: v2,
                    principal_kind: "reserved".into(),
                    principal_id: "p".into(),
                    selector_kind: SelectorKind::Category,
                    selector: "llm-provider".into(),
                    operation: GrantOperation::Read,
                },
                v2,
                None,
            ),
            (
                "SetCategory",
                AdminOpBody::SetCategory {
                    items: None,
                    v: v2,
                    credential_id: "id".into(),
                    mode: SetCategoryMode::Set,
                    categories: vec!["llm-provider".into()],
                },
                v2,
                Some("id"),
            ),
            (
                "SetProviders",
                AdminOpBody::SetProviders {
                    items: None,
                    v: v2,
                    credential_id: "id".into(),
                    mode: SetProvidersMode::Add,
                    provider_ids: vec!["zai-coding-plan".into()],
                },
                v2,
                Some("id"),
            ),
            (
                "SetPlan",
                AdminOpBody::SetPlan {
                    v: v2,
                    credential_id: "id".into(),
                    plan_tier: Some("pro_200".into()),
                    since_ms: None,
                    items: None,
                },
                v2,
                Some("id"),
            ),
            (
                "SetChargeBasis",
                AdminOpBody::SetChargeBasis {
                    v: v2,
                    credential_id: "id".into(),
                    incarnation: Some("incarnation".into()),
                    charge_basis: Some(ChargeBasis::MeteredApi),
                    allowance: None,
                    items: None,
                },
                v2,
                Some("id"),
            ),
            (
                "ClearCondition",
                AdminOpBody::ClearCondition {
                    v: v1,
                    credential_id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "LostLoginDrop",
                AdminOpBody::LostLoginDrop {
                    v: v1,
                    credential_id: "id".into(),
                },
                v1,
                Some("id"),
            ),
            (
                "SyncResolve",
                AdminOpBody::SyncResolve {
                    v: v1,
                    id: "credential:opaque:example".into(),
                    keep: "a".repeat(32),
                    candidates: None,
                },
                v1,
                Some("opaque:example"),
            ),
            (
                "SyncClearCondition",
                AdminOpBody::SyncClearCondition {
                    v: v1,
                    peer: "b".repeat(32),
                    reason: "handover_unavailable".into(),
                },
                v1,
                None,
            ),
            (
                "Reclassify",
                AdminOpBody::Reclassify {
                    v: v2,
                    force: false,
                },
                v2,
                None,
            ),
            (
                "FederationGateSet",
                AdminOpBody::FederationGateSet {
                    v: v2,
                    enabled: true,
                },
                v2,
                None,
            ),
            (
                "RecoveryPasskeyPhoneRequest",
                AdminOpBody::RecoveryPasskeyPhoneRequest { v: v2 },
                v2,
                None,
            ),
            (
                "RecoveryPasskeyPhoneStatus",
                AdminOpBody::RecoveryPasskeyPhoneStatus {
                    v: v2,
                    request_id: "00112233445566778899aabbccddeeff".into(),
                },
                v2,
                None,
            ),
            (
                "RecoveryKeyCreatePrepare",
                AdminOpBody::RecoveryKeyCreatePrepare {
                    v: v2,
                    replace: false,
                },
                v2,
                None,
            ),
            (
                "RecoveryPasswordFileCreate",
                AdminOpBody::RecoveryPasswordFileCreate {
                    v: v2,
                    password: "fixture".into(),
                    create_request_id: None,
                },
                v2,
                None,
            ),
            (
                "RecoveryKeyCreateConfirm",
                AdminOpBody::RecoveryKeyCreateConfirm {
                    v: v2,
                    request_id: "00112233445566778899aabbccddeeff".into(),
                    recovery_key_id: "ffeeddccbbaa99887766554433221100".into(),
                },
                v2,
                None,
            ),
            (
                "RecoveryTransferStatus",
                AdminOpBody::RecoveryTransferStatus(RecoveryTransferStatusArgs {
                    v: v2,
                    request_id: None,
                    start_id: None,
                }),
                v2,
                None,
            ),
            (
                "RecoveryTransferCancel",
                AdminOpBody::RecoveryTransferCancel(RecoveryTransferCancelArgs {
                    v: v2,
                    request_id: "00112233445566778899aabbccddeeff".into(),
                }),
                v2,
                None,
            ),
            (
                "RecoveryTransferStart",
                AdminOpBody::RecoveryTransferStart(RecoveryTransferStartArgs {
                    v: v2,
                    from: "fed-computer:00112233445566778899aabbccddeeff".into(),
                    expect_id: "ffeeddccbbaa99887766554433221100".into(),
                    replace: false,
                    start_id: "00112233445566778899aabbccddeeff".into(),
                }),
                v2,
                None,
            ),
            (
                "SecretMultiHostSet",
                AdminOpBody::SecretMultiHostSet {
                    v: v2,
                    enabled: true,
                },
                v2,
                None,
            ),
            (
                "SecretPhoneGateSet",
                AdminOpBody::SecretPhoneGateSet {
                    v: v2,
                    enabled: true,
                },
                v2,
                None,
            ),
            (
                "SecretPut",
                AdminOpBody::SecretPut(SecretPutBody::legacy(
                    v2,
                    crate::agent_secret::SecretPut {
                        port: None,
                        kind: "agent_api_key".into(),
                        name: "key".into(),
                        host: Some("x.test".into()),
                        path_prefix: None,
                        location: Some("authorization_bearer".into()),
                        origin: None,
                        rules: None,
                        origins: None,
                        program: None,
                        r#use: None,
                        targets: None,
                        material_b64url: "".into(),
                    },
                    None,
                )),
                v2,
                None,
            ),
            (
                "SecretDelete",
                AdminOpBody::SecretDelete {
                    items: None,
                    computer: None,
                    v: v2,
                    name: "key".into(),
                },
                v2,
                None,
            ),
            (
                "SecretSetThisComputerOnly",
                AdminOpBody::SecretSetThisComputerOnly {
                    v: ADMIN_OP_SCHEMA_V1,
                    name: "key".into(),
                    this_computer_only: true,
                    incarnation: None,
                    items: None,
                },
                ADMIN_OP_SCHEMA_V1,
                None,
            ),
            (
                "SecretRevokeGrant",
                AdminOpBody::SecretRevokeGrant {
                    v: v2,
                    request: SecretRevokeGrantRequest::Plain {
                        grant_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                    },
                },
                v2,
                None,
            ),
            (
                "SecretHomeSet",
                AdminOpBody::SecretHomeSet {
                    v: v2,
                    home: SecretHomeTarget::ThisVault,
                },
                v2,
                None,
            ),
            (
                "FederationSelfSet",
                AdminOpBody::FederationSelfSet {
                    v: v2,
                    member: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                },
                v2,
                None,
            ),
            (
                "TransferInit",
                AdminOpBody::TransferInit {
                    v: v2,
                    self_member: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                },
                v2,
                Some(crate::federation::VAULT_TRANSFER_ID),
            ),
            (
                "TransferRecover",
                AdminOpBody::TransferRecover { v: v2 },
                v2,
                Some(crate::federation::VAULT_TRANSFER_ID),
            ),
            (
                "TransferSend",
                AdminOpBody::TransferSend {
                    v: v2,
                    credential_id: "id".into(),
                    to: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                },
                v2,
                Some("id"),
            ),
            (
                "LoginMove",
                AdminOpBody::LoginMove {
                    v: v2,
                    credential_id: "id".into(),
                    to: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                    drop_handles: false,
                },
                v2,
                Some("id"),
            ),
            (
                "LoginMoveCancel",
                AdminOpBody::LoginMoveCancel {
                    v: v2,
                    credential_id: "id".into(),
                },
                v2,
                Some("id"),
            ),
            (
                "TransferResume",
                AdminOpBody::TransferResume {
                    v: v2,
                    transfer_id: "00".repeat(16),
                },
                v2,
                None,
            ),
            (
                "TransferReceive",
                AdminOpBody::TransferReceive { v: v2 },
                v2,
                None,
            ),
            (
                "TransferAccept",
                AdminOpBody::TransferAccept {
                    v: v2,
                    transfer_id: "00".repeat(16),
                    from: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                    replace: false,
                },
                v2,
                None,
            ),
            (
                "TransferReject",
                AdminOpBody::TransferReject {
                    v: v2,
                    transfer_id: "00".repeat(16),
                    from: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                },
                v2,
                None,
            ),
            (
                "RemoteAdd",
                AdminOpBody::RemoteAdd {
                    v: v2,
                    credential_id: "id".into(),
                    home: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                },
                v2,
                Some("id"),
            ),
            (
                "RemoteRemove",
                AdminOpBody::RemoteRemove {
                    v: v2,
                    credential_id: "id".into(),
                },
                v2,
                Some("id"),
            ),
            ("RemoteList", AdminOpBody::RemoteList { v: v2 }, v2, None),
            (
                "MemberGrant",
                AdminOpBody::MemberGrant {
                    v: v2,
                    member: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                    operation: MemberGrantOperation::TransferDeliver,
                    selector: MemberGrantSelector::None,
                },
                v2,
                None,
            ),
            (
                "MemberRevoke",
                AdminOpBody::MemberRevoke {
                    v: v2,
                    member: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                    operation: MemberGrantOperation::RemoteRead,
                    selector: MemberGrantSelector::Category("llm-provider".into()),
                },
                v2,
                None,
            ),
            ("MemberList", AdminOpBody::MemberList { v: v2 }, v2, None),
        ];
        for (name, op, version, lock) in variants {
            assert_eq!(op.schema_version(), version, "{name} schema field");
            assert_eq!(op.required_schema_version(), version, "{name} pairing row");
            assert!(op.has_valid_schema_version(), "{name} must be admitted");
            assert_eq!(op.lock_id(), lock, "{name} lock row");
        }

        assert!(!AdminOpBody::Invalidate {
            v: v2,
            id: "id".into()
        }
        .has_valid_schema_version());
        assert!(!AdminOpBody::Reclassify {
            v: v1,
            force: false
        }
        .has_valid_schema_version());
    }
}

#[cfg(test)]
mod operator_sign_tests {
    use super::*;
    use crate::key::MasterKey;
    use crate::test_support::open_ready_sqlite;
    use crate::test_support::TestTempDir;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use ring::signature::{UnparsedPublicKey, ED25519};

    fn vault() -> (TestTempDir, EncryptedStore) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "operator-sign-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let descriptor = StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([0x61; 32])).unwrap();
        (root, store)
    }

    fn record(kind: CredentialKind, enabled: bool) -> VaultRecord {
        let der = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der.as_ref())
        );
        let mut record = VaultRecord::new_static(kind, "operator", pem.into_bytes(), None);
        record.operator_sign = enabled;
        // Deliberately leave audit_each_signature false: admin signing must audit
        // independently of the bus path's optional audit policy.
        record
    }

    fn put(store: &EncryptedStore, id: &str, record: &VaultRecord) {
        store
            .create_audited(id, record, AuditCtx::route_admin(AuditOp::Put, "test"))
            .unwrap();
    }

    fn sign(
        store: &EncryptedStore,
        id: &str,
        payload: &[u8],
        actor: &str,
    ) -> Result<serde_json::Value, StoreOpError> {
        apply(
            store,
            AdminOpBody::OperatorSign {
                v: ADMIN_OP_SCHEMA_V1,
                id: id.into(),
                payload_b64: base64::engine::general_purpose::STANDARD.encode(payload),
            },
            actor,
            crate::admin_approval::ApprovalContext::Exempt,
        )
    }

    fn unhex(value: &str) -> Vec<u8> {
        assert!(value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    const ACCOUNT_KEY: &str = "signing:ck-account-machine:1";

    fn account_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/account-approval-v1/transcripts.json"
        ))
        .unwrap()
    }

    fn account_sign_op(id: &str, payload: &str) -> AdminOpBody {
        AdminOpBody::OperatorSign {
            v: 1,
            id: id.into(),
            payload_b64: base64::engine::general_purpose::STANDARD.encode(payload),
        }
    }

    #[test]
    fn account_approval_requires_live_confirmation_without_audit() {
        let (_root, store) = vault();
        put(
            &store,
            ACCOUNT_KEY,
            &record(CredentialKind::SigningKey, true),
        );
        let vectors = account_vectors();
        let transcript = vectors["approvals"][0]["transcript"].as_str().unwrap();
        let before = store.audit_tip().unwrap();
        for (actor, context) in [
            ("offline-cli", ApprovalContext::Offline),
            ("route-admin", ApprovalContext::Exempt),
        ] {
            let result = apply(
                &store,
                account_sign_op(ACCOUNT_KEY, transcript),
                actor,
                context,
            );
            assert!(
                match context {
                    ApprovalContext::Offline =>
                        matches!(result, Err(StoreOpError::ApprovalRequiresVault)),
                    _ => matches!(result, Err(StoreOpError::ApprovalStale)),
                },
                "{result:?}"
            );
        }
        assert_eq!(store.audit_tip().unwrap(), before);
    }

    #[test]
    fn account_approval_cannot_reuse_plan_for_changed_expiry() {
        let (_root, store) = vault();
        put(
            &store,
            ACCOUNT_KEY,
            &record(CredentialKind::SigningKey, true),
        );
        let vectors = account_vectors();
        let transcript = vectors["approvals"][0]["transcript"].as_str().unwrap();
        let (prefix, _) = transcript.rsplit_once('|').unwrap();
        let op = account_sign_op(ACCOUNT_KEY, transcript);
        let plan = op.plan_account_approval(&store).unwrap().unwrap();
        let before = store.audit_tip().unwrap();
        // Change only the expiry; the human comparison code is identical.
        let changed = account_sign_op(ACCOUNT_KEY, &format!("{prefix}|2000000000001"));
        assert!(matches!(
            apply_with_confirmed_account_approval(
                &store,
                changed,
                "route-admin",
                ApprovalContext::Exempt,
                plan
            ),
            Err(StoreOpError::ApprovalStale)
        ));
        assert_eq!(store.audit_tip().unwrap(), before);
    }

    #[test]
    fn other_account_transcripts_and_keys_keep_the_existing_operator_signature() {
        let (_root, store) = vault();
        let catalog_key = "signing:catalog:1";
        for id in [ACCOUNT_KEY, catalog_key] {
            put(&store, id, &record(CredentialKind::SigningKey, true));
        }
        let samples = account_vectors();
        let exchange: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/account-machine/vectors.json"
        ))
        .unwrap();
        let exchange = exchange["proofs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|proof| proof["name"] == "worker:cortexkit-account")
            .unwrap();
        let ordinary = samples["ordinary"]
            .as_array()
            .unwrap()
            .iter()
            .chain(std::iter::once(exchange))
            .map(|case| (ACCOUNT_KEY, case["transcript"].as_str().unwrap()));
        let approval_on_catalog = (
            catalog_key,
            samples["approvals"][0]["transcript"].as_str().unwrap(),
        );
        for (id, payload) in ordinary.chain(std::iter::once(approval_on_catalog)) {
            let op = account_sign_op(id, payload);
            assert!(op.approval_preview().is_none());
            assert!(op.plan_account_approval(&store).unwrap().is_none());
            let result = apply(&store, op, "offline-cli", ApprovalContext::Offline).unwrap();
            UnparsedPublicKey::new(&ED25519, unhex(result["public_key_hex"].as_str().unwrap()))
                .verify(
                    payload.as_bytes(),
                    &unhex(result["signature_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
    }

    #[test]
    fn operator_bus_signing_checks_purpose_before_any_write() {
        let (_root, store) = vault();
        store.ensure_fleet_keys(1).unwrap();
        for id in crate::signing::BUS_SIGNING_KEY_IDS {
            let (accepted, refused) = crate::test_support::bus_signing_inputs(id);
            assert!(
                sign(&store, id, &accepted[0], "offline-cli").is_err(),
                "startup must not opt into operator signing"
            );
            let mut record = store.get(id).unwrap();
            record.operator_sign = true;
            store
                .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
            for payload in refused {
                let changes: u64 = store
                    .with_raw_conn(|conn| {
                        conn.query_row("SELECT total_changes()", [], |r| {
                            crate::store::get_sql_uint(r, 0)
                        })
                    })
                    .unwrap();
                assert!(
                    matches!(
                        sign(&store, id, &payload, "offline-cli"),
                        Err(StoreOpError::Encode(_))
                    ),
                    "{id}: {} bytes",
                    payload.len()
                );
                let after: u64 = store
                    .with_raw_conn(|conn| {
                        conn.query_row("SELECT total_changes()", [], |r| {
                            crate::store::get_sql_uint(r, 0)
                        })
                    })
                    .unwrap();
                assert_eq!(after, changes, "refused operator input must write nothing");
            }
            for payload in accepted {
                let count = store.read_audit(None).unwrap().len();
                let result = sign(&store, id, &payload, "offline-cli").unwrap();
                UnparsedPublicKey::new(&ED25519, unhex(result["public_key_hex"].as_str().unwrap()))
                    .verify(&payload, &unhex(result["signature_hex"].as_str().unwrap()))
                    .unwrap();
                assert_eq!(
                    store.read_audit(None).unwrap().len(),
                    count + 1,
                    "operator signatures always retain history"
                );
            }
        }
    }

    #[test]
    fn operator_sign_commits_payload_hash_and_returns_a_verifiable_signature() {
        let (_root, store) = vault();
        put(
            &store,
            "signing:machine:1",
            &record(CredentialKind::SigningKey, true),
        );
        let payload = b"server challenge\0\xff\n";
        for actor in ["route-admin", "offline-cli"] {
            let result = sign(&store, "signing:machine:1", payload, actor).unwrap();
            assert_eq!(
                result
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                ["audit_seq", "key_id", "public_key_hex", "signature_hex"]
            );
            let public = result["public_key_hex"].as_str().unwrap();
            let signature = result["signature_hex"].as_str().unwrap();
            assert_eq!(public.len(), 64);
            assert_eq!(signature.len(), 128);
            let public = unhex(public);
            UnparsedPublicKey::new(&ED25519, &public)
                .verify(payload, &unhex(signature))
                .unwrap();
            assert_eq!(result["key_id"], crate::signing::key_id_for_public(&public));
            let rows = store.read_audit(None).unwrap();
            let row = rows.last().unwrap();
            assert_eq!(row.op, "sign");
            assert_eq!(row.credential_id.as_deref(), Some("signing:machine:1"));
            assert_eq!(row.actor, actor);
            // The reply carries the seq of the row committed in the same
            // transaction, so an operator script can name its audit row.
            assert_eq!(result["audit_seq"].as_i64(), Some(row.seq));
            let hash: String = crate::store::payload_hash(payload)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(row.payload_hash.as_deref(), Some(hash.as_str()));
            assert_eq!(row.payload_hash.as_ref().unwrap().len(), 64);
            assert!(!format!("{row:?}").contains("server challenge"));
        }
        assert_eq!(
            store
                .read_audit(None)
                .unwrap()
                .iter()
                .filter(|r| r.op == "sign")
                .count(),
            2
        );
    }

    #[test]
    fn operator_sign_refuses_unflagged_wrong_kind_and_unknown_identically_without_audit() {
        let (_root, store) = vault();
        for id in [
            "signing:unflagged:1",
            "signing:cortexkit-root:1",
            "signing:gh-manifest-root:1",
        ] {
            put(&store, id, &record(CredentialKind::SigningKey, false));
        }
        put(
            &store,
            "apikey:wrong-kind",
            &record(CredentialKind::ApiKey, true),
        );
        let before = store.read_audit(None).unwrap().len();
        for id in [
            "signing:unflagged:1",
            "signing:cortexkit-root:1",
            "signing:gh-manifest-root:1",
            "apikey:wrong-kind",
            "signing:unknown:1",
        ] {
            // A malformed payload must not take precedence over the permission fence.
            let error = apply(
                &store,
                AdminOpBody::OperatorSign {
                    v: 1,
                    id: id.into(),
                    payload_b64: "!".into(),
                },
                "offline-cli",
                crate::admin_approval::ApprovalContext::Offline,
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "record encode failed: key is not marked for operator signing"
            );
            let error = sign(&store, id, b"challenge", "offline-cli").unwrap_err();
            assert_eq!(
                error.to_string(),
                "record encode failed: key is not marked for operator signing"
            );
            assert_eq!(store.read_audit(None).unwrap().len(), before);
        }
    }

    #[test]
    fn operator_sign_accepts_the_cap_and_refuses_one_byte_over_without_audit() {
        let (_root, store) = vault();
        put(
            &store,
            "signing:machine:1",
            &record(CredentialKind::SigningKey, true),
        );
        let before = store.read_audit(None).unwrap().len();
        let error = sign(
            &store,
            "signing:machine:1",
            &vec![0; MAX_OPERATOR_SIGN_PAYLOAD + 1],
            "offline-cli",
        )
        .unwrap_err();
        assert!(error.to_string().contains("signing cap"));
        let error = apply(
            &store,
            AdminOpBody::OperatorSign {
                v: 1,
                id: "signing:machine:1".into(),
                payload_b64: "!".into(),
            },
            "offline-cli",
            crate::admin_approval::ApprovalContext::Offline,
        )
        .unwrap_err();
        assert!(error.to_string().contains("not valid base64"));
        assert_eq!(store.read_audit(None).unwrap().len(), before);
        let result = sign(
            &store,
            "signing:machine:1",
            &vec![0; MAX_OPERATOR_SIGN_PAYLOAD],
            "offline-cli",
        )
        .unwrap();
        assert_eq!(result["signature_hex"].as_str().unwrap().len(), 128);
        assert_eq!(store.read_audit(None).unwrap().len(), before + 1);
    }

    #[test]
    fn operator_sign_audit_failure_returns_error_and_no_signature() {
        let (root, store) = vault();
        put(
            &store,
            "signing:machine:1",
            &record(CredentialKind::SigningKey, true),
        );
        let before = store.read_audit(None).unwrap().len();
        // Refuse only sign rows in the real append transaction; successful signing
        // above proves that this fixture's key and payload are otherwise usable.
        let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
        db.execute_batch("CREATE TRIGGER refuse_sign_audit BEFORE INSERT ON audit_log WHEN NEW.op = 'sign' BEGIN SELECT RAISE(ABORT, 'injected sign audit failure'); END;").unwrap();
        let result = sign(&store, "signing:machine:1", b"challenge", "offline-cli");
        assert!(
            matches!(result, Err(StoreOpError::Store(ref message)) if message.contains("injected sign audit failure")),
            "audit failure must return an error and no signature: {result:?}"
        );
        assert_eq!(store.read_audit(None).unwrap().len(), before);
        db.execute_batch("DROP TRIGGER refuse_sign_audit;").unwrap();
        assert!(sign(&store, "signing:machine:1", b"challenge", "offline-cli").is_ok());
    }

    #[test]
    fn operator_sign_debug_redacts_payload() {
        let op = AdminOpBody::OperatorSign {
            v: 1,
            id: "signing:machine:1".into(),
            payload_b64: "c2VjcmV0".into(),
        };
        let rendered = format!("{op:?}");
        assert!(!rendered.contains("c2VjcmV0"));
        assert!(rendered.contains("<redacted>"));
    }
}

#[cfg(test)]
mod remote_record_handle_tests {
    use super::*;
    use crate::federation::NewRemoteRecord;
    use crate::key::MasterKey;
    use crate::test_support::open_ready_sqlite;
    use crate::test_support::TestTempDir;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

    fn vault() -> (TestTempDir, EncryptedStore) {
        let root = TestTempDir::new(format!("remote-record-handle-{}", std::process::id()));
        let descriptor = StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([0x62; 32])).unwrap();
        (root, store)
    }

    /// A remote record's token is fetched from its home on each read, so no handle may
    /// reach it: minting one is refused by name and writes no handle and no audit row.
    #[test]
    fn minting_a_handle_for_a_remote_record_is_refused_as_remote_record() {
        let (_root, store) = vault();
        let id = "oauth:anthropic:remote";
        store
            .remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: id.into(),
                home_member: "fed-computer:0123456789abcdef0123456789abcdef".into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: RecordIdentity::default(),
                home_version: 1,
                categories: vec![],
            })
            .unwrap();
        let audit_before = store.read_audit(None).unwrap().len();
        let refused = apply(
            &store,
            AdminOpBody::MintHandle {
                v: ADMIN_OP_SCHEMA_V1,
                id: id.into(),
            },
            "offline-cli",
            crate::admin_approval::ApprovalContext::Offline,
        );
        match refused {
            Err(StoreOpError::Encode(message)) => {
                assert!(message.starts_with(REMOTE_RECORD_CODE), "{message}")
            }
            other => panic!("expected the remote_record refusal, got {other:?}"),
        }
        // A minted handle writes a `mint_handle` audit row in the same transaction, so
        // an unchanged chain also proves no handle row was stored.
        assert_eq!(store.read_audit(None).unwrap().len(), audit_before);
    }
}
