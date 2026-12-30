//! Credential custody logic for the claustrum subc module (the credential vault).
//!
//! This crate holds the custody logic of the credential vault: the crash-safe
//! refresh state machine and master-key resolution. The bounded per-provider
//! refresh adapters are re-exported from `claustrum-providers`.
//! The typed `VaultRecord`, canonical `OAuthCredential`,
//! and value-level encryption envelope are re-exported from `claustrum-model`.
//! It is wire-agnostic — it never speaks the subc protocol;
//! `credentials-module` is the thin binary that does.
//!
//! See docs/architecture.md for how the parts fit together and the invariants they
//! keep, and SECURITY.md for the threat model. Built behind a security-conformance suite
//! (kill -9 mid-refresh, lease-handover mid-write, fail-closed matrix) that is a ship
//! gate, not a nice-to-have. Envelope decoding is covered by the never-panic proptest
//! in `envelope.rs`, not by a separate fuzz target.
#![forbid(unsafe_code)]

mod account_approval;
pub mod admin_auth;
pub mod admin_ops;
pub mod catalog_trust;
pub mod charge_basis;
pub use store::admin_approval;
pub use store::admin_widening;
pub mod agent_policy;
pub use claustrum_model::agent_secret;
pub use claustrum_providers::apns;
pub use claustrum_providers::apns_submit;
pub mod audit;
pub use claustrum_providers::bedrock;
pub use claustrum_providers::catalog;
pub mod causes;
pub mod contract;
pub use claustrum_model::credential_id;
pub mod deposit_cookie;
pub use claustrum_providers::device_flow;
pub mod display_name;
pub mod engine;
#[cfg(test)]
mod engine_tests;
pub mod enrollment;
pub use claustrum_model::envelope;
pub mod federation;
pub mod fleet;
pub mod fleet_record_guard;
pub use claustrum_model::fusiform_providers;
pub mod gateway;
pub mod gh_manifest;
pub use claustrum_providers::google_login;
pub use claustrum_providers::google_workspace;
pub use claustrum_providers::granted_scopes;
pub mod health;
pub mod hub_counters;
pub use claustrum_providers::http;
pub mod kem;
pub mod machine_id;
pub use claustrum_model::key;
pub use claustrum_providers::list_auth_method;
pub mod login_sharing;
pub use claustrum_model::oauth;
pub use claustrum_providers::oauth_login;
pub use claustrum_providers::own_client;
pub use claustrum_providers::plan_detection;
pub mod plan_tier;
mod process_hardening;
pub mod program_place_reading;
pub mod provider_identity;
pub mod provider_ids;
pub mod push_key;
pub use claustrum_model::record;
pub mod recovery;
pub mod recovery_transfer;
pub use claustrum_providers::refresh_adapters;
pub mod resolver;
pub use claustrum_model::secret;
pub mod settings;
pub mod shared_copy;
pub mod signing;
pub use claustrum_providers::slack;
pub mod store;
#[cfg(test)]
#[path = "../../credentials-module/tests/fixtures/bot-grants-switch-v1/check.rs"]
mod switch_samples;
pub mod sync_seal;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub use claustrum_providers::token_key::{
    validate_fields as validate_token_key_fields, TokenKeyError,
};
pub mod usable;

pub use process_hardening::harden_process;

pub use admin_auth::{
    generate_admin_nonce, vault_id_for_canonical_dir, AdminMacKey, TranscriptParts,
    ADMIN_NONCE_LEN, ADMIN_TAG_LEN, VAULT_ID_LEN,
};
pub use admin_ops::{AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2};
pub use audit::{AlarmReason, AuditEntry, AuditOp, AuditRecord, AuthEventKind, ReporterSource};
pub use catalog::{
    category_defaults, credential_type, login_provider, serves_for, ApiKeyProvider, AuthDescriptor,
    AuthScheme, CredentialCategory, DeviceKind, ExchangeWire, InvalidKeyEvidence, KeyValidation,
    LoginProvider, ModelVendor, API_KEY_PROVIDERS, LOGIN_PROVIDERS,
};
pub use contract::{keychain_service_for, vault_id_for, MODULE_ID, STORAGE_NAMESPACE};
pub use credential_id::{
    default_refresh_adapter, parse_credential_id, AuthMethod, ParsedCredentialId,
};
pub use device_flow::{
    run_device_flow, run_openai_device_flow, DeviceAuthorization, DeviceBodyEncoding,
    DeviceFlowConfig, DeviceTokens,
};
pub use engine::{EngineError, ReauthReason, Reconciliation, RefreshEngine};
pub use enrollment::{
    constant_time_hash_eq, decode_lower_hex_32, enrollment_secret_hash, is_lower_hex_32,
    valid_enrollment_name, EnrollmentDisposition, EnrollmentError, EnrollmentPoll,
    EnrollmentProposal, EnrollmentRefusal, EnrollmentRotation, ENROLLMENT_LIVE_LIMIT,
    ENROLLMENT_PENDING_TTL_MS,
};
pub use envelope::{open, seal, EnvelopeError, RecordBinding};
pub use gateway::{
    gateway_provider_vendor, gateway_settings_digest, validate_gateway_settings, GatewayAuth,
    GatewayFixedRule, GatewayHeader, GatewaySettings, GatewaySettingsRule, ValidatedGateway,
};
pub use health::{VaultHealth, VaultHealthStatus};
pub use http::ReqwestTransport;
pub use key::{KeyId, MasterKey};
pub use list_auth_method::{list_auth_method, list_auth_method_with_gateway, ListAuthMethod};
pub use oauth::OAuthCredential;
pub use provider_ids::{
    check_provider_ids, ProviderIdRule, MAX_PROVIDER_IDS_PER_CREDENTIAL, MAX_PROVIDER_ID_LEN,
    MIN_PROVIDER_ID_LEN,
};
pub use record::{CredentialKind, VaultRecord, RECORD_SCHEMA_VERSION};

/// The canonical uppercase Crockford representation of a 128-bit ULID.
pub fn valid_ulid(value: &str) -> bool {
    value.len() == 26
        && value.as_bytes()[0] <= b'7'
        && value
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

/// Non-secret fields opened for the operator's connectors projection, including
/// lifecycle states for which ordinary credential reads must not return material.
#[derive(Clone, Debug)]
pub struct ConnectorRecordMetadata {
    pub id: String,
    pub incarnation: String,
    pub created_at_ms: Option<i64>,
    pub state: record::RecordState,
    pub categories: Vec<String>,
    pub provider_ids: Vec<String>,
    pub kind: &'static str,
    pub auth_method: Option<ListAuthMethod>,
    pub resource: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub signed_in_at_ms: Option<i64>,
    pub identity: record::RecordIdentity,
    pub detected_plan: Option<plan_detection::DetectedPlan>,
    pub plan_tier: Option<String>,
    pub token_ends_at_ms: Option<i64>,
    /// The person kept this key on this computer only; sync never publishes it.
    pub this_computer_only: bool,
}

pub struct ConnectorRow<T> {
    pub record: T,
    pub permissions: Vec<String>,
    pub auth_reason: Option<String>,
    pub condition: Option<store::Condition>,
    pub sync_conflict: Option<store::SyncConflict>,
    pub sync: Option<store::SyncInventory>,
}

/// Who holds one visible `cg_` credential permission, read in the same snapshot as
/// the rows that list its id, so a reader can name the permission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionHolder {
    /// `reserved` for a module, `enrolled` for an enrolled consumer.
    pub principal_kind: String,
    pub principal_id: String,
    /// An enrolled holder's display name, the `holder.label` the permission list
    /// shows. Module holders have none stored.
    pub label: Option<String>,
}

/// The non-secret facts that name one `connectors.list` row.
pub struct ConnectorNaming {
    pub kind: &'static str,
    pub incarnation: String,
    pub provider_ids: Vec<String>,
    /// The row's company gateway settings by its id; empty when it has none.
    pub gateways: std::collections::HashMap<String, StoredGatewaySettings>,
}

pub struct ConnectorInventory {
    pub local: Vec<ConnectorRow<ConnectorRecordMetadata>>,
    pub remote: Vec<ConnectorRow<federation::RemoteInventoryRow>>,
    /// The holder of every permission id a row lists, by `cg_` id.
    pub permission_holders: std::collections::BTreeMap<String, PermissionHolder>,
    pub providers: Vec<store::RegisteredProvider>,
    pub gateways: std::collections::HashMap<String, StoredGatewaySettings>,
    pub charge_basis: store::ChargeBasisInventory,
    pub computer: Option<String>,
    /// Logins on their way to another vault, by id.
    pub moving: std::collections::BTreeMap<String, store::LeavingLogin>,
    /// Logins of other computers that aren't here because a login here has their id.
    pub hidden_logins: Vec<store::HiddenLogin>,
    /// Logins that went from here with a computer that was removed.
    pub lost_logins: Vec<store::LostLogin>,
}
pub use refresh_adapters::anthropic::AnthropicAdapter;
pub use refresh_adapters::antigravity::AntigravityAdapter;
pub use refresh_adapters::cursor::CursorAdapter;
pub use refresh_adapters::devin::DevinAdapter;
pub use refresh_adapters::digitalocean::DigitalOceanAdapter;
pub use refresh_adapters::github_app::GithubAppAdapter;
pub use refresh_adapters::github_copilot::GithubCopilotAdapter;
pub use refresh_adapters::google::GoogleAdapter;
pub use refresh_adapters::kimi::KimiAdapter;
pub use refresh_adapters::openai::OpenAiAdapter;
pub use refresh_adapters::snowflake::SnowflakeAdapter;
pub use refresh_adapters::xai::XaiAdapter;
pub use refresh_adapters::{
    HttpResponse, HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens, ValidityOutcome,
};
pub use resolver::{
    bootstrap, resolve, CredentialManager, KeySource, KeychainCli, MasterKeyError, MasterKeyStore,
    OperatorPathStore, ResolverConfig, SecretService, SystemCredential,
};
pub use store::{
    handle_hash, mint_handle, payload_hash, refresh_token_hash, DepositCookieOutcome,
    EncryptedStore, GrantOperation, MintedHandle, ReadGrant, RecordMeta, RecordState,
    RefreshIntent, ScopedCoverage, ScopedListRow, ScopedListSnapshot, ScopedReadRefusal,
    SelectorKind, SetCategoryMode, SetProvidersMode, StoreOpError, StoredGatewaySettings,
    GATEWAY_SETTINGS_SCHEMA_VERSION, PROVIDER_ID_SCHEMA_VERSION,
};
