//! Provider registries and the non-secret classification derived from credential ids.
//!
//! `categories` is authorization data: a mistaken value can widen a category grant.
//! `serves` is advisory consumer metadata: it never participates in authorization.

use crate::{google_login as google, google_workspace as workspace, refresh_adapters, slack};
use std::borrow::Cow;
use ModelVendor::{Anthropic, Google, Meta, Moonshot, OpenAI, XAI};
#[cfg(test)]
use ModelVendor::{DeepSeek, Inception, MiniMax, Qwen, Zhipu};

mod field_keys;
mod sign_in_warning;
mod token_keys;
pub use field_keys::{
    field_key_provider, field_key_provider_for_credential, FieldKeyProvider, FIELD_KEY_PROVIDERS,
};
pub use sign_in_warning::{
    new_sign_in_offered, sign_in_warning, sign_in_warning_for_id, ProviderRules, SignInWarning,
    PLAN_RULES_SHOWN,
};
pub use token_keys::{
    TokenKeyField, TokenKeyFieldKind, TokenKeyJwtFormat, TokenKeyProvider, TOKEN_KEY_PROVIDERS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CredentialCategory {
    LlmProvider,
    LlmGateway,
    DataWarehouse,
    CloudInfrastructure,
    /// Keys for web search APIs (Tavily, Kagi, Exa, Parallel, Brave, Firecrawl, Jina,
    /// TinyFish, SearXNG). Kept apart from `llm-provider` for search-only providers: every
    /// model consumer is granted `llm-provider`, and a search key filed there would reach
    /// all of them.
    WebSearch,
    MediaProvider,
    EmbeddingProvider,
    Connector,
    ChatBot,
}

impl CredentialCategory {
    pub const ALL: &[Self] = &[
        Self::LlmProvider,
        Self::LlmGateway,
        Self::DataWarehouse,
        Self::CloudInfrastructure,
        Self::WebSearch,
        Self::MediaProvider,
        Self::EmbeddingProvider,
        Self::Connector,
        Self::ChatBot,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LlmProvider => "llm-provider",
            Self::LlmGateway => "llm-gateway",
            Self::DataWarehouse => "data-warehouse",
            Self::CloudInfrastructure => "cloud-infrastructure",
            Self::WebSearch => "web-search",
            Self::MediaProvider => "media-provider",
            Self::EmbeddingProvider => "embedding-provider",
            Self::Connector => "connector",
            Self::ChatBot => "chat-bot",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModelVendor {
    Anthropic,
    OpenAI,
    Google,
    XAI,
    DeepSeek,
    Mistral,
    Moonshot,
    Zhipu,
    Meta,
    Qwen,
    Perplexity,
    Nvidia,
    MiniMax,
    Xiaomi,
    StepFun,
    /// Inception Labs, whose own model family is Mercury.
    Inception,
}

impl ModelVendor {
    pub const ALL: &[Self] = &[
        Self::Anthropic,
        Self::OpenAI,
        Self::Google,
        Self::XAI,
        Self::DeepSeek,
        Self::Mistral,
        Self::Moonshot,
        Self::Zhipu,
        Self::Meta,
        Self::Qwen,
        Self::Perplexity,
        Self::Nvidia,
        Self::MiniMax,
        Self::Xiaomi,
        Self::StepFun,
        Self::Inception,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAI => "openai",
            Self::Google => "google",
            Self::XAI => "xai",
            Self::DeepSeek => "deepseek",
            Self::Mistral => "mistral",
            Self::Moonshot => "moonshot",
            Self::Zhipu => "zhipu",
            Self::Meta => "meta",
            Self::Qwen => "qwen",
            Self::Perplexity => "perplexity",
            Self::Nvidia => "nvidia",
            Self::MiniMax => "minimax",
            Self::Xiaomi => "xiaomi",
            Self::StepFun => "stepfun",
            Self::Inception => "inception",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Anthropic => "Anthropic",
            Self::OpenAI => "OpenAI",
            Self::Google => "Google",
            Self::XAI => "xAI",
            Self::DeepSeek => "DeepSeek",
            Self::Mistral => "Mistral AI",
            Self::Moonshot => "Moonshot AI",
            Self::Zhipu => "Zhipu AI",
            Self::Meta => "Meta",
            Self::Qwen => "Qwen (Alibaba)",
            Self::Perplexity => "Perplexity",
            Self::Nvidia => "NVIDIA",
            Self::MiniMax => "MiniMax",
            Self::Xiaomi => "Xiaomi",
            Self::StepFun => "StepFun",
            Self::Inception => "Inception Labs",
        }
    }
}

/// Provider identities used to resolve model-family routing aliases, not key offerings.
/// Qwen's model family is published under Alibaba; product-specific ids stay on rows.
pub const MODEL_VENDOR_FUSIFORM_IDS: &[(ModelVendor, &str)] = &[
    (ModelVendor::Anthropic, "anthropic"),
    (ModelVendor::OpenAI, "openai"),
    (ModelVendor::Google, "google"),
    (ModelVendor::XAI, "xai"),
    (ModelVendor::DeepSeek, "deepseek"),
    (ModelVendor::Mistral, "mistral"),
    (ModelVendor::Moonshot, "moonshotai"),
    (ModelVendor::Zhipu, "zhipuai"),
    (ModelVendor::Meta, "meta"),
    (ModelVendor::Qwen, "alibaba"),
    (ModelVendor::Perplexity, "perplexity"),
    (ModelVendor::Nvidia, "nvidia"),
    (ModelVendor::MiniMax, "minimax"),
    (ModelVendor::Xiaomi, "xiaomi"),
    (ModelVendor::StepFun, "stepfun-ai"),
    (ModelVendor::Inception, "inception"),
];

const LLM: &[CredentialCategory] = &[CredentialCategory::LlmProvider];
const LLM_AND_MEDIA: &[CredentialCategory] = &[
    CredentialCategory::LlmProvider,
    CredentialCategory::MediaProvider,
];
const MEDIA: &[CredentialCategory] = &[CredentialCategory::MediaProvider];
const LLM_AND_WEB_SEARCH: &[CredentialCategory] = &[
    CredentialCategory::LlmProvider,
    CredentialCategory::WebSearch,
];
const DATA_WAREHOUSE: &[CredentialCategory] = &[CredentialCategory::DataWarehouse];
const CLOUD_INFRASTRUCTURE: &[CredentialCategory] = &[CredentialCategory::CloudInfrastructure];
const WEB_SEARCH: &[CredentialCategory] = &[CredentialCategory::WebSearch];
const EMBEDDING: &[CredentialCategory] = &[CredentialCategory::EmbeddingProvider];
const NO_CATEGORIES: &[CredentialCategory] = &[];

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthScheme {
    Bearer,
    Raw,
    Key,
    Token,
    Basic,
}

impl AuthScheme {
    /// The scheme name used in credential replies.
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Raw => "raw",
            Self::Key => "key",
            Self::Token => "token",
            Self::Basic => "basic",
        }
    }

    /// How the provider expects the key to appear in the request header.
    pub fn header_value(self, key: &str) -> Cow<'_, str> {
        match self {
            Self::Bearer => Cow::Owned(format!("Bearer {key}")),
            Self::Raw => Cow::Borrowed(key),
            Self::Key => Cow::Owned(format!("Key {key}")),
            Self::Token => Cow::Owned(format!("Token {key}")),
            Self::Basic => Cow::Owned(format!("Basic {key}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct AuthDescriptor {
    pub header: &'static str,
    pub scheme: AuthScheme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct InvalidKeyEvidence {
    pub status: u16,
    pub error_code: Option<&'static str>,
    /// RFC 6901 pointer to the observed string, present exactly when `error_code` is.
    pub error_code_field: Option<&'static str>,
}

const BEARER_AUTH: AuthDescriptor = AuthDescriptor {
    header: "authorization",
    scheme: AuthScheme::Bearer,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyValidation {
    OpenAiChat {
        base_url: &'static str,
        model: &'static str,
    },
    AnthropicMessages {
        base_url: &'static str,
        model: &'static str,
    },
    /// Amazon Q's API-key GET requires `TokenType: API_KEY` as well as a bearer.
    /// Curl probes on 2026-10-06 with prefixed and malformed synthetic keys both
    /// returned 403 (AccessDeniedException header; body: "The bearer token included
    /// in the request is invalid."). CodeWhisperer ListAvailableProfiles instead
    /// returned 200 with empty profiles for an invalid key, so it cannot verify keys.
    AwsApiKeyGet { url: &'static str },
    /// Firecrawl's credit-usage read returns a documented, exact invalid-token error.
    FirecrawlCreditUsage { url: &'static str },
    /// TinyFish's wallet read returns a documented `INVALID_API_KEY` error code.
    TinyFishWallet { url: &'static str },
    /// GitHub's signed-in user read. Only a 401 refuses the key: GitHub also answers 403
    /// for rate limits, which say nothing about the key.
    GithubUser { url: &'static str },
    GetEndpoint {
        url: &'static str,
        extra_headers: &'static [(&'static str, &'static str)],
    },
    /// An intentionally unusable JSON request checks authentication without running
    /// inference. Only the exact recorded status and JSON error reject the key.
    PostForInvalidKey {
        url: &'static str,
        body: &'static str,
    },
    /// Cloudflare Workers AI: `GET {api_base}/accounts/{account_id}/ai/models/search?per_page=1`
    /// with a Bearer token. Free and read-only, and unlike `/user/tokens/verify` (which
    /// account-owned tokens fail) it checks the token and the account pairing at once.
    /// The row must carry an `account_id_prompt`, since the account id is part of the URL.
    CloudflareWorkersAiModels { api_base: &'static str },
    /// The key is stored without any probe. Used where no check is possible without
    /// something this table cannot express (a provider-specific header, a per-deployment
    /// base URL, a model-denied response that must not count as a bad key), or where the
    /// provider has no endpoint that rejects a bad key. A probe that refuses a valid key
    /// blocks the login outright, which is worse than not checking. `reason` is printed
    /// at login so the operator knows the key was not verified and why.
    Unvalidated { reason: &'static str },
}

/// The accepted shape of a provider account id, checked at login before any network
/// call so a typo is refused locally instead of surfacing as a confusing provider error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountIdFormat {
    /// Exactly 32 lowercase hexadecimal characters: the shape of a Cloudflare account id.
    LowerHex32,
}

impl AccountIdFormat {
    pub fn accepts(self, value: &str) -> bool {
        match self {
            Self::LowerHex32 => {
                value.len() == 32
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }
        }
    }

    /// The shape in words, for the refusal message.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::LowerHex32 => "32 lowercase hexadecimal characters (0-9, a-f)",
        }
    }
}

/// A second, NON-secret value some API-key logins need besides the key: the provider
/// account the key acts on. Login asks for it after the key, as visible input (or takes
/// `--account-id`), and stores it as the record's `identity.account_id`, which the read
/// surface serves to consumers on `credential.get_scoped` and `credential.list_scoped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountIdPrompt {
    /// Shown in the interactive prompt; says where to find the value.
    pub label: &'static str,
    pub format: AccountIdFormat,
}

/// How login converts pasted dashboard input to the value stored in the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEntry {
    AsPasted,
    /// Encode a plaintext username:password pair for HTTP Basic authentication.
    BasicPair,
}

#[derive(Debug, Clone, Copy)]
pub struct ApiKeyProvider {
    pub key: &'static str,
    /// Published Fusiform provider id for joining display facts, independent of routing ids.
    /// `None` only for a pending row or a non-model connector.
    pub fusiform_provider_id: Option<&'static str>,
    pub default_provider_ids: &'static [&'static str],
    pub display_name: &'static str,
    pub default_id: &'static str,
    pub dashboard_url: &'static str,
    pub placeholder: &'static str,
    pub entry: KeyEntry,
    pub auth: Option<AuthDescriptor>,
    pub hosts: &'static [&'static str],
    /// Provider documentation for the key presentation and fixed receiving hosts.
    pub hosts_doc: &'static str,
    /// Recorded refusal for a deliberately bogus key. Fixed-body POST checks use
    /// this evidence to distinguish an invalid key from other refusals.
    pub invalid_key: Option<InvalidKeyEvidence>,
    pub validation: KeyValidation,
    /// Response header that identifies the organization on a successful GET probe.
    pub org_id_header: Option<&'static str>,
    pub categories: &'static [CredentialCategory],
    pub serves: &'static [ModelVendor],
    /// `Some` only for providers whose key is unusable without an account id (Cloudflare
    /// Workers AI puts the account in every request path). Every other row is `None`.
    pub account_id_prompt: Option<AccountIdPrompt>,
}

/// Rows waiting for a decision about their published Fusiform provider id, or for that id
/// to reach the vendored provider list.
/// Remove a row from this list when assigning its published id; mapped rows cannot stay here.
pub const PENDING_FUSIFORM_PROVIDER_IDS: &[(&str, &str)] = &[];

/// Hosted service connectors do not have model-provider identities in Fusiform.
pub const NON_MODEL_CONNECTOR_KEYS: &[&str] = &["pagerduty", "github"];

/// Reviewed Fusiform ids deliberately not carried by an API-key row, paired with
/// one of the reasons below. Unreviewed providers remain gaps, not automatic skips.
pub const FUSIFORM_PROVIDER_SKIPS: &[(&str, &str)] = &[
    // Bedrock API keys are bound to the AWS Region they were created in, and each Region
    // has its own bedrock-runtime host.
    (
        "amazon-bedrock",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // Atomic Chat is a local desktop app with no hosted API or API key.
    ("atomic-chat", "no API key in its documentation"),
    // Azure OpenAI sends each key to its own resource's {resource}.openai.azure.com host.
    (
        "azure",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // AI Gateway requests carry the Cloudflare account id and gateway id in the URL.
    (
        "cloudflare-ai-gateway",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // Databricks model serving is reached through each workspace's own host.
    (
        "databricks",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // Copilot takes a GitHub account token, not an inference key, and the Copilot runtime
    // uses it at a host chosen per account: github.com, or the enterprise's own hostname
    // under GitHub Enterprise Cloud with data residency.
    (
        "github-copilot",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // GitLab Duo takes a GitLab token sent to the user's own instance (GitLab.com,
    // Self-Managed or Dedicated), which exchanges it for short-lived AI gateway tokens.
    (
        "gitlab",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // Search does not select credentials by provider id. The same Kimi Code key keeps
    // its model-provider identity rather than adopting the separate search offering id.
    (
        "kimi-for-coding",
        "a web-search offering served by an existing model key row, which keeps its model identity",
    ),
    // LM Studio tokens belong to a local server at the user's own address and port,
    // not a fixed hosted API; authentication is optional on that server.
    (
        "lmstudio",
        "a user-hosted local server rather than a fixed provider API",
    ),
    // Lynkr is a self-hosted proxy. Its sk- placeholder is not a provider API key;
    // authentication to models happens with the configured upstream's credentials.
    ("lynkr", "no API key in its documentation"),
    // Modal proxy authentication needs both a token ID and token secret; dedicated
    // inference endpoints also have deployment-specific URLs.
    (
        "modal",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // Neon AI Gateway tokens are sent to a branch-specific hostname.
    (
        "neon",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // OCI Generative AI keys belong to one region and its regional inference host.
    (
        "oci",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // OpenReason now documents telemetry ingestion, not a model API. Its ingestion
    // key does not authenticate model requests to an OpenReason inference service.
    ("openreason", "no API key in its documentation"),
    // QVAC serves its API from a local runtime at the user's chosen address and port.
    (
        "qvac",
        "a user-hosted local server rather than a fixed provider API",
    ),
    // SAP AI Core exchanges a client ID and client secret for an access token.
    (
        "sap-ai-core",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // Cortex PATs are sent to the user's own <account-identifier>.snowflakecomputing.com.
    (
        "snowflake-cortex",
        "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    ),
    // The organization guide issues the same Umans Code keys as the existing umans row.
    ("umans-ai", "a duplicate offering of an existing row"),
    // These services have closed or their documented API/documentation hosts no longer resolve.
    ("neosmith", "the service is discontinued or unreachable"),
    ("routing-run", "the service is discontinued or unreachable"),
    // Public pages do not establish both where the key goes and how it is presented.
    (
        "ebcloud",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "hetzner",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "kuae-cloud-coding-plan",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "nova",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "qihang-ai",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "scnet-token-plan",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "scx-ai",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "tencent-coding-plan",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "tencent-token-plan",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "tencent-token-plan-intl",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "tencent-tokenhub",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "tokenrouter",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "vispark",
        "its public documentation does not name both the API host and the key header",
    ),
    // IBM Cloud API keys must first be exchanged for expiring IAM bearer tokens.
    (
        "watsonx",
        "the key is exchanged for a short-lived token before use",
    ),
    // New Fusiform listings with no publicly verifiable hosted key configuration.
    (
        "butler",
        "its public documentation does not name both the API host and the key header",
    ),
    ("cedarllm", "the service is discontinued or unreachable"),
    (
        "humain",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "teapot-router",
        "its public documentation does not name both the API host and the key header",
    ),
    (
        "tenstorrent",
        "its public documentation does not name both the API host and the key header",
    ),
    ("unbiased", "the service is discontinued or unreachable"),
];

/// The permitted dispositions for a provider researched but not added to the catalog.
pub const FUSIFORM_SKIP_REASONS: &[&str] = &[
    "OAuth only",
    "no API key in its documentation",
    "a duplicate offering of an existing row",
    "a second secret or a per-account host in the style of Azure, Bedrock or Vertex",
    "a user-hosted local server rather than a fixed provider API",
    "the service is discontinued or unreachable",
    "its public documentation does not name both the API host and the key header",
    "the key is exchanged for a short-lived token before use",
    "a web-search offering served by an existing model key row, which keeps its model identity",
];

mod rows;

pub use rows::API_KEY_PROVIDERS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Xai,
    OpenAi,
    GithubCopilot,
    Kimi,
    Meta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeWire {
    AnthropicJson,
    RfcForm,
    HostedMcp(refresh_adapters::mcp::Profile),
    GenericMcp,
}

#[derive(Debug, Clone, Copy)]
pub struct LoginProvider {
    pub key: &'static str,
    /// The product name shown on a connector row, when the catalog knows it.
    pub connector_display_name: Option<&'static str>,
    /// A connectors-page category; group-based categories take precedence.
    pub connector_category: Option<&'static str>,
    /// The model catalog id for this login's provider card and plan rows, when
    /// confirmed. Kept on the login row for display; it is not a routing id.
    pub fusiform_provider_id: Option<&'static str>,
    pub authorize_url: &'static str,
    pub token_url: &'static str,
    pub client_id: &'static str,
    pub redirect_uri: &'static str,
    pub scopes: &'static [&'static str],
    pub extra_authorize_params: &'static [(&'static str, &'static str)],
    pub adapter_name: &'static str,
    pub default_id: &'static str,
    pub exchange: ExchangeWire,
    pub needs_oidc_nonce: bool,
    pub exchange_echoes_challenge: bool,
    pub paste_prompt: &'static str,
    /// A redirect the provider renders as a visible `code#state` instead of
    /// redirecting to a socket. Used ONLY when no loopback listener is bound, so an
    /// operator approving on another machine has something short to carry back.
    /// `None` means this provider has no such URL and paste stays address-bar shaped.
    pub code_redirect_uri: Option<&'static str>,
    /// The paste prompt for `code_redirect_uri`. Required when it is `Some`.
    pub code_paste_prompt: Option<&'static str>,
    pub device: Option<DeviceKind>,
    pub categories: &'static [CredentialCategory],
    pub serves: &'static [ModelVendor],
    /// Exact hosts a consumer may send this provider's access token to. The
    /// consumer's send check depends on this list not containing any other host.
    /// Sorted and unique; consumers must not interpret the order as a preference.
    pub hosts: &'static [&'static str],
    /// The catalog provider ids a fresh login stores when the operator passes no
    /// `--provider-id`. Profiles name defaults recognized by their consumers.
    /// Entries without a default store no provider id unless the operator gives one.
    pub default_provider_ids: &'static [&'static str],
    /// The first sign-in to a new id needs the person's own OAuth app: they supply
    /// its client id and secret, and the vault seals that client with the login.
    /// Signing in again on an existing id reuses the sealed client. Sign-in lists
    /// mark these entries `"client": "own"` so apps need not know provider names.
    pub own_client: bool,
}

const fn mcp_login(
    key: &'static str,
    display: &'static str,
    category: &'static str,
    profile: Option<refresh_adapters::mcp::Profile>,
    hosts: &'static [&'static str],
    provider_ids: &'static [&'static str],
) -> LoginProvider {
    use refresh_adapters::mcp;
    let (scopes, adapter_name, default_id, exchange) = match profile {
        Some(profile) => (
            profile.scopes,
            mcp::ADAPTER_NAME,
            profile.default_id,
            ExchangeWire::HostedMcp(profile),
        ),
        None => (
            &[] as &[&str],
            mcp::GENERIC_ADAPTER_NAME,
            mcp::GENERIC_DEFAULT_ID,
            ExchangeWire::GenericMcp,
        ),
    };
    LoginProvider {
        key,
        connector_display_name: Some(display),
        connector_category: Some(category),
        fusiform_provider_id: None,
        authorize_url: "",
        token_url: "",
        client_id: "",
        redirect_uri: refresh_adapters::mcp::LOOPBACK_REDIRECT,
        scopes,
        extra_authorize_params: &[],
        adapter_name,
        default_id,
        exchange,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt:
            "After approving, paste the full callback URL from the browser's address bar:",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: &[CredentialCategory::Connector],
        serves: &[],
        hosts,
        default_provider_ids: provider_ids,
        own_client: false,
    }
}

pub const LOGIN_PROVIDERS: &[LoginProvider] = &[
    LoginProvider {
        key: "anthropic",
        connector_display_name: Some("Claude"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("anthropic"),
        authorize_url: refresh_adapters::anthropic::AUTHORIZE_URL,
        token_url: refresh_adapters::anthropic::LOGIN_TOKEN_URL,
        client_id: refresh_adapters::anthropic::CLAUDE_CODE_CLIENT_ID,
        redirect_uri: refresh_adapters::anthropic::LOGIN_REDIRECT_URI,
        scopes: refresh_adapters::anthropic::LOGIN_SCOPES,
        extra_authorize_params: refresh_adapters::anthropic::LOGIN_EXTRA_AUTHORIZE_PARAMS,
        adapter_name: refresh_adapters::anthropic::ADAPTER_NAME,
        default_id: "oauth:anthropic",
        exchange: ExchangeWire::AnthropicJson,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "After approving, the browser will fail to connect to localhost:54545 — that is expected (nothing listens there).\nCopy the FULL URL from the browser's address bar (or the code#state if shown) and paste it here, then Enter:",
        // The only verified code-display redirect in this table: the same OAuth app
        // registers it, and the first-party anthropic-auth plugin uses it in
        // production with this client id.
        code_redirect_uri: Some(refresh_adapters::anthropic::LOGIN_CODE_REDIRECT_URI),
        code_paste_prompt: Some("After approving, the page shows a short code of the form code#state (a long code, a '#', then a shorter value).\nCopy the WHOLE thing, including the '#', and paste it here, then Enter:"),
        device: None,
        categories: LLM,
        serves: &[Anthropic],
        hosts: &["api.anthropic.com"],
        default_provider_ids: &["anthropic"],
        own_client: false,
    },
    LoginProvider {
        key: "openai",
        connector_display_name: Some("ChatGPT"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("openai"),
        authorize_url: refresh_adapters::openai::AUTHORIZE_URL,
        token_url: refresh_adapters::openai::TOKEN_URL,
        client_id: refresh_adapters::openai::CODEX_CLIENT_ID,
        redirect_uri: refresh_adapters::openai::LOGIN_REDIRECT_URI,
        scopes: refresh_adapters::openai::LOGIN_SCOPES,
        extra_authorize_params: refresh_adapters::openai::LOGIN_EXTRA_AUTHORIZE_PARAMS,
        adapter_name: refresh_adapters::openai::ADAPTER_NAME,
        default_id: "chatgpt:openai",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "After approving, the browser will fail to connect to localhost:1455 — that is expected (nothing listens there).\nCopy the FULL URL from the browser's address bar and paste it here, then Enter:",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: Some(DeviceKind::OpenAi),
        categories: LLM,
        serves: &[OpenAI],
        hosts: &["chatgpt.com"],
        default_provider_ids: &["openai"],
        own_client: false,
    },
    LoginProvider {
        key: "xai",
        connector_display_name: Some("xAI Grok"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("xai"),
        authorize_url: refresh_adapters::xai::AUTHORIZE_URL,
        token_url: refresh_adapters::xai::TOKEN_URL,
        client_id: refresh_adapters::xai::GROK_CLI_CLIENT_ID,
        redirect_uri: refresh_adapters::xai::LOGIN_REDIRECT_URI,
        scopes: refresh_adapters::xai::LOGIN_SCOPES,
        extra_authorize_params: refresh_adapters::xai::LOGIN_EXTRA_AUTHORIZE_PARAMS,
        adapter_name: refresh_adapters::xai::ADAPTER_NAME,
        default_id: "oauth:xai",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: true,
        exchange_echoes_challenge: true,
        paste_prompt: "After approving, the browser will fail to connect to 127.0.0.1:56121 — that is expected (nothing listens there).\nCopy the FULL URL from the browser's address bar and paste it here, then Enter:",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: Some(DeviceKind::Xai),
        categories: LLM,
        serves: &[XAI],
        hosts: &["api.x.ai"],
        default_provider_ids: &["xai"],
        own_client: false,
    },
    LoginProvider {
        key: "github-copilot",
        connector_display_name: Some("GitHub Copilot"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("github-copilot"),
        authorize_url: "",
        token_url: refresh_adapters::github_copilot::DEVICE_TOKEN_URL,
        client_id: refresh_adapters::github_copilot::CLIENT_ID,
        redirect_uri: "",
        scopes: &["read:user"],
        extra_authorize_params: &[],
        adapter_name: refresh_adapters::github_copilot::ADAPTER_NAME,
        default_id: "copilot:github",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: Some(DeviceKind::GithubCopilot),
        categories: LLM,
        serves: &[OpenAI, Anthropic, Google, XAI],
        hosts: &[],
        default_provider_ids: &[],
        own_client: false,
    },
    LoginProvider {
        key: "kimi",
        connector_display_name: Some("Kimi"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("kimi-code-plan-global"),
        authorize_url: "",
        token_url: refresh_adapters::kimi::TOKEN_URL,
        client_id: refresh_adapters::kimi::CLIENT_ID,
        redirect_uri: "",
        scopes: &[],
        extra_authorize_params: &[],
        adapter_name: refresh_adapters::kimi::ADAPTER_NAME,
        default_id: "oauth:kimi",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: Some(DeviceKind::Kimi),
        categories: LLM,
        serves: &[Moonshot],
        hosts: &[],
        default_provider_ids: &[],
        own_client: false,
    },
    LoginProvider {
        key: "meta",
        connector_display_name: Some("Meta AI"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("meta"),
        authorize_url: "",
        token_url: refresh_adapters::meta::DEVICE_TOKEN_URL,
        client_id: refresh_adapters::meta::CLIENT_ID,
        redirect_uri: "",
        scopes: &[],
        extra_authorize_params: &[],
        adapter_name: refresh_adapters::meta::ADAPTER_NAME,
        default_id: "oauth:meta",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: Some(DeviceKind::Meta),
        categories: LLM,
        serves: &[Meta],
        hosts: &["api.meta.ai"],
        default_provider_ids: &["meta"],
        own_client: false,
    },
    LoginProvider {
        key: "google",
        connector_display_name: Some("Gemini"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("google"),
        authorize_url: google::AUTHORIZE_URL,
        token_url: google::TOKEN_URL,
        client_id: "681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com",
        redirect_uri: google::GEMINI_REDIRECT_URI,
        scopes: google::SCOPES,
        extra_authorize_params: google::AUTHORIZE_EXTRA_PARAMS,
        adapter_name: "google",
        default_id: "oauth:google",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "After approving, the browser may fail to connect to 127.0.0.1:8085 — that is expected. Copy the FULL URL from the address bar and paste it here, then Enter:",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: LLM,
        serves: &[Google],
        hosts: &[],
        default_provider_ids: &[],
        own_client: false,
    },
    LoginProvider {
        key: "google-workspace",
        connector_display_name: Some("Google Workspace"),
        connector_category: None,
        fusiform_provider_id: None,
        authorize_url: workspace::AUTHORIZE_URL,
        token_url: workspace::TOKEN_URL,
        client_id: "", // sign-in supplies the user's Desktop client
        redirect_uri: workspace::REDIRECT_URI,
        scopes: workspace::IDENTITY_SCOPES,
        extra_authorize_params: workspace::AUTH_PARAMS,
        adapter_name: workspace::PROVIDER,
        default_id: workspace::DEFAULT_ID,
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "Copy the FULL URL from the browser address bar and paste it here, then Enter:",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: &[CredentialCategory::Connector],
        serves: &[],
        hosts: &[
            "calendarmcp.googleapis.com",
            "chatmcp.googleapis.com",
            "docsmcp.googleapis.com",
            "drivemcp.googleapis.com",
            "gmailmcp.googleapis.com",
            "people.googleapis.com",
            "sheetsmcp.googleapis.com",
            "slidesmcp.googleapis.com",
            "tasksmcp.googleapis.com",
        ],
        default_provider_ids: &[],
        own_client: true,
    },
    LoginProvider {
        key: "slack",
        connector_display_name: Some("Slack"),
        connector_category: None,
        fusiform_provider_id: None,
        authorize_url: slack::AUTHORIZE_URL,
        token_url: slack::TOKEN_URL,
        client_id: "",
        redirect_uri: slack::REDIRECT_URI,
        scopes: &[],
        extra_authorize_params: &[],
        adapter_name: slack::PROVIDER,
        default_id: slack::DEFAULT_ID,
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "Copy the FULL URL from the browser address bar and paste it here, then Enter:",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: &[CredentialCategory::Connector],
        serves: &[],
        hosts: &["mcp.slack.com"],
        default_provider_ids: &[],
        own_client: true,
    },
    LoginProvider {
        key: "antigravity",
        connector_display_name: Some("Antigravity"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: Some("google"),
        authorize_url: google::AUTHORIZE_URL,
        token_url: google::TOKEN_URL,
        client_id: "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com",
        redirect_uri: google::ANTIGRAVITY_REDIRECT_URI,
        scopes: google::SCOPES,
        extra_authorize_params: google::AUTHORIZE_EXTRA_PARAMS,
        adapter_name: refresh_adapters::antigravity::ADAPTER_NAME,
        default_id: "antigravity:google",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "After approving, the browser may fail to connect to 127.0.0.1:51121 — that is expected. Copy the FULL URL from the address bar and paste it here, then Enter:",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: LLM,
        serves: &[Google, Anthropic, OpenAI],
        hosts: &[
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
        ],
        default_provider_ids: &["google"],
        own_client: false,
    },
    LoginProvider {
        key: "cursor",
        connector_display_name: Some("Cursor"),
        connector_category: Some("ai_models"),
        fusiform_provider_id: None,
        authorize_url: refresh_adapters::cursor::LOGIN_URL,
        token_url: refresh_adapters::cursor::TOKEN_URL,
        client_id: "",
        redirect_uri: "",
        scopes: &[],
        extra_authorize_params: &[],
        adapter_name: refresh_adapters::cursor::ADAPTER_NAME,
        default_id: refresh_adapters::cursor::DEFAULT_ID,
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "Cursor login is completed by browser polling.",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: LLM,
        serves: &[Anthropic, OpenAI, Google, XAI],
        hosts: &[],
        default_provider_ids: &[],
        own_client: false,
    },
    LoginProvider {
        key: "devin",
        connector_display_name: Some("Devin"),
        connector_category: None,
        fusiform_provider_id: None,
        authorize_url: refresh_adapters::devin::AUTHORIZE_URL,
        token_url: refresh_adapters::devin::TOKEN_URL,
        client_id: "",
        redirect_uri: refresh_adapters::devin::LOGIN_REDIRECT_URI,
        scopes: &[],
        extra_authorize_params: &[],
        adapter_name: refresh_adapters::devin::ADAPTER_NAME,
        default_id: refresh_adapters::devin::DEFAULT_ID,
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "After approving Devin, paste the callback URL.",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: NO_CATEGORIES,
        serves: &[],
        hosts: &[],
        default_provider_ids: &[],
        own_client: false,
    },
    LoginProvider {
        key: "snowflake",
        connector_display_name: Some("Snowflake"),
        connector_category: None,
        fusiform_provider_id: None,
        authorize_url: refresh_adapters::snowflake::TOKEN_URL_BASE,
        token_url: refresh_adapters::snowflake::TOKEN_URL_BASE,
        client_id: refresh_adapters::snowflake::CLIENT_ID,
        redirect_uri: "http://127.0.0.1:0/",
        scopes: &[],
        extra_authorize_params: &[],
        adapter_name: refresh_adapters::snowflake::ADAPTER_NAME,
        default_id: "oauth:snowflake",
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "After approving Snowflake, paste the callback URL.",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: DATA_WAREHOUSE,
        serves: &[],
        hosts: &[],
        default_provider_ids: &[],
        own_client: false,
    },
    LoginProvider {
        key: "digitalocean",
        connector_display_name: Some("DigitalOcean"),
        connector_category: None,
        fusiform_provider_id: None,
        authorize_url: refresh_adapters::digitalocean::AUTHORIZE_URL,
        token_url: refresh_adapters::digitalocean::AUTHORIZE_URL,
        client_id: refresh_adapters::digitalocean::CLIENT_ID,
        redirect_uri: refresh_adapters::digitalocean::REDIRECT_URI,
        scopes: refresh_adapters::digitalocean::SCOPES,
        extra_authorize_params: &[],
        adapter_name: refresh_adapters::digitalocean::ADAPTER_NAME,
        default_id: refresh_adapters::digitalocean::DEFAULT_ID,
        exchange: ExchangeWire::RfcForm,
        needs_oidc_nonce: false,
        exchange_echoes_challenge: false,
        paste_prompt: "After approving DigitalOcean, paste the full callback URL including its fragment.",
        code_redirect_uri: None,
        code_paste_prompt: None,
        device: None,
        categories: CLOUD_INFRASTRUCTURE,
        serves: &[],
        hosts: &[],
        default_provider_ids: &[],
        own_client: false,
    },
    mcp_login("notion", "Notion", "connector", Some(refresh_adapters::mcp::NOTION), &[refresh_adapters::mcp::NOTION.host], &["notion"]),
    mcp_login("linear", "Linear", "connector", Some(refresh_adapters::mcp::LINEAR), &[refresh_adapters::mcp::LINEAR.host], &["linear"]),
    mcp_login("atlassian", "Atlassian", "documents", Some(refresh_adapters::mcp::ATLASSIAN), &[refresh_adapters::mcp::ATLASSIAN.host], &["atlassian"]),
    mcp_login("canva", "Canva", "design", Some(refresh_adapters::mcp::CANVA), &[refresh_adapters::mcp::CANVA.host], &["canva"]),
    mcp_login("stripe", "Stripe", "data", Some(refresh_adapters::mcp::STRIPE), &[refresh_adapters::mcp::STRIPE.host], &["stripe"]),
    mcp_login("vercel", "Vercel", "infrastructure", Some(refresh_adapters::mcp::VERCEL), &[refresh_adapters::mcp::VERCEL.host], &["vercel"]),
    mcp_login("figma", "Figma", "design", Some(refresh_adapters::mcp::FIGMA), &[refresh_adapters::mcp::FIGMA.host], &["figma"]),
    mcp_login("supabase", "Supabase", "data", Some(refresh_adapters::mcp::SUPABASE), &[refresh_adapters::mcp::SUPABASE.host], &["supabase"]),
    mcp_login("mcp", "MCP server", "connector", None, &[], &[]),
];

pub fn api_key_provider(key: &str) -> Option<&'static ApiKeyProvider> {
    API_KEY_PROVIDERS.iter().find(|entry| entry.key == key)
}

pub fn login_provider(key: &str) -> Option<&'static LoginProvider> {
    LOGIN_PROVIDERS.iter().find(|entry| entry.key == key)
}

/// The login entry that a credential id names: its default id, alone or with more after a
/// colon (an account, a label).
pub fn login_provider_for_id(id: &str) -> Option<&'static LoginProvider> {
    LOGIN_PROVIDERS
        .iter()
        .filter(|entry| {
            id.strip_prefix(entry.default_id)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
        })
        .max_by_key(|entry| entry.default_id.len())
}

/// A login without a catalogued receiving host has no host fact to serve.
pub fn login_hosts(id: &str, adapter: &str) -> Option<&'static [&'static str]> {
    LOGIN_PROVIDERS
        .iter()
        .find_map(|entry| receiving_login_hosts(entry, id, adapter))
}

fn receiving_login_hosts(
    entry: &LoginProvider,
    id: &str,
    adapter: &str,
) -> Option<&'static [&'static str]> {
    if entry.adapter_name != adapter || entry.hosts.is_empty() {
        return None;
    }
    // The shared MCP adapter does not identify a receiving host without the record id.
    if matches!(entry.exchange, ExchangeWire::HostedMcp(profile)
        if !crate::oauth_login::login_id_is_valid(profile.default_id, id))
    {
        return None;
    }
    Some(entry.hosts)
}

const LOGIN_CONDITIONS: &[(&str, &str, &[&str])] = &[
    (
        refresh_adapters::antigravity::ADAPTER_NAME,
        "provider_verification_required",
        &["accounts.google.com"],
    ),
    (
        refresh_adapters::antigravity::ADAPTER_NAME,
        "provider_ineligible",
        &[],
    ),
    // Google suspended the account's access. Only Google's appeal lifts it, and its
    // refusal carries no appeal link, so this reason never carries one either.
    (
        refresh_adapters::antigravity::ADAPTER_NAME,
        "provider_suspended",
        &[],
    ),
];

/// `None` means the adapter does not admit this reason. An empty host list means
/// the reason is admitted but cannot carry an action link.
pub fn condition_link_hosts(adapter: &str, reason: &str) -> Option<&'static [&'static str]> {
    LOGIN_CONDITIONS
        .iter()
        .find(|(name, admitted, _)| *name == adapter && *admitted == reason)
        .map(|(_, _, hosts)| *hosts)
}

#[cfg(test)]
#[test]
fn only_antigravity_admits_login_conditions() {
    let verification = "provider_verification_required";
    let ineligible = "provider_ineligible";
    let suspended = "provider_suspended";
    assert_eq!(
        condition_link_hosts("antigravity", verification),
        Some(["accounts.google.com"].as_slice()),
    );
    assert_eq!(
        condition_link_hosts("antigravity", ineligible),
        Some([].as_slice())
    );
    assert_eq!(
        condition_link_hosts("antigravity", suspended),
        Some([].as_slice())
    );
    assert_eq!(condition_link_hosts("antigravity", "future_reason"), None);
    for login in LOGIN_PROVIDERS
        .iter()
        .filter(|row| row.adapter_name != "antigravity")
    {
        assert_eq!(condition_link_hosts(login.adapter_name, verification), None);
        assert_eq!(condition_link_hosts(login.adapter_name, ineligible), None);
        assert_eq!(condition_link_hosts(login.adapter_name, suspended), None);
    }
}

/// Published providers still awaiting a reviewed row or skip, ordered by provider id.
/// Any API-key row carrying an id covers it, independent of its routing defaults.
pub fn missing_fusiform_providers() -> Vec<&'static crate::fusiform_providers::FusiformProvider> {
    uncovered_fusiform_providers(
        crate::fusiform_providers::fusiform_providers(),
        API_KEY_PROVIDERS,
        FUSIFORM_PROVIDER_SKIPS,
    )
}

fn uncovered_fusiform_providers<'a>(
    providers: &'a [crate::fusiform_providers::FusiformProvider],
    rows: &[ApiKeyProvider],
    skips: &[(&str, &str)],
) -> Vec<&'a crate::fusiform_providers::FusiformProvider> {
    let mut missing: Vec<_> = providers
        .iter()
        .filter(|provider| {
            !rows
                .iter()
                .any(|row| row.fusiform_provider_id == Some(provider.id.as_str()))
                && !skips.iter().any(|(id, _)| *id == provider.id)
        })
        .collect();
    missing.sort_by(|left, right| left.id.cmp(&right.id));
    missing
}

#[derive(Debug, Clone, Copy)]
enum CatalogEntry<'a> {
    ApiKey(&'a ApiKeyProvider),
    Login(&'a LoginProvider),
}

impl CatalogEntry<'_> {
    fn categories(self) -> &'static [CredentialCategory] {
        match self {
            Self::ApiKey(entry) => entry.categories,
            Self::Login(entry) => entry.categories,
        }
    }

    fn serves(self) -> &'static [ModelVendor] {
        match self {
            Self::ApiKey(entry) => entry.serves,
            Self::Login(entry) => entry.serves,
        }
    }
}

#[cfg(feature = "test-support")]
thread_local! {
    static CATALOG_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count catalog lookups on the current thread and reset the counter.
#[cfg(feature = "test-support")]
pub fn take_catalog_lookups() -> usize {
    CATALOG_LOOKUPS.with(|lookups| lookups.replace(0))
}

fn catalog_match(id: &str) -> Option<CatalogEntry<'static>> {
    catalog_lookup(PROVIDER_CATALOG, id, None).0
}

fn catalog_id_matches(id: &str) -> impl Fn(&str) -> bool + '_ {
    let boundary_id = id
        .match_indices(':')
        .nth(1)
        .map_or(id, |(end, _)| &id[..end]);
    move |default_id| id == default_id || boundary_id == default_id
}

fn catalog_lookup<'a>(
    catalog: ProviderCatalog<'a>,
    id: &str,
    login_adapter: Option<&str>,
) -> (Option<CatalogEntry<'a>>, Option<&'static [&'static str]>) {
    #[cfg(feature = "test-support")]
    CATALOG_LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
    let matches = catalog_id_matches(id);

    let mut entry = catalog
        .api_keys
        .iter()
        .find(|entry| matches(entry.default_id))
        .map(CatalogEntry::ApiKey);
    let mut login_hosts = None;
    for login in catalog.logins {
        if entry.is_some() && (login_adapter.is_none() || login_hosts.is_some()) {
            break;
        }
        if entry.is_none() && matches(login.default_id) {
            entry = Some(CatalogEntry::Login(login));
        }
        if login_hosts.is_none() {
            login_hosts =
                login_adapter.and_then(|adapter| receiving_login_hosts(login, id, adapter));
        }
    }
    (entry, login_hosts)
}

/// A borrowed catalog. Tests can supply alternate rows to simulate changes to receiving hosts
/// or auth descriptors without changing the tables used in production.
#[derive(Debug, Clone, Copy)]
pub struct ProviderCatalog<'a> {
    pub api_keys: &'a [ApiKeyProvider],
    pub logins: &'a [LoginProvider],
    pub token_keys: &'a [TokenKeyProvider],
}

pub const PROVIDER_CATALOG: ProviderCatalog<'static> = ProviderCatalog {
    api_keys: API_KEY_PROVIDERS,
    logins: LOGIN_PROVIDERS,
    token_keys: TOKEN_KEY_PROVIDERS,
};

/// The store maps record kinds onto this gate before looking up inventory metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogKeyKind {
    /// Existing kinds retain the API-key and login tables' ID-based matching.
    Legacy,
    /// Only a token-key record can match a row in the token-key table.
    TokenKey,
}

impl<'a> ProviderCatalog<'a> {
    pub fn api_key_provider(self, key: &str) -> Option<&'a ApiKeyProvider> {
        self.api_keys.iter().find(|row| row.key == key)
    }

    pub fn token_key_provider(self, key: &str) -> Option<&'a TokenKeyProvider> {
        self.token_keys.iter().find(|row| row.key == key)
    }

    pub fn inventory_provider(
        self,
        id: &str,
        login_adapter: Option<&str>,
        kind: CatalogKeyKind,
    ) -> InventoryProviderView<'a> {
        match kind {
            CatalogKeyKind::Legacy if id.starts_with("tokenkey:") => {
                InventoryProviderView::default()
            }
            CatalogKeyKind::Legacy => legacy_inventory_provider(self, id, login_adapter),
            CatalogKeyKind::TokenKey => {
                let matches = catalog_id_matches(id);
                let token_key = self.token_keys.iter().find(|row| matches(row.default_id));
                InventoryProviderView {
                    catalogued: token_key.is_some(),
                    token_key,
                    serves: token_key.map(|row| row.serves).unwrap_or_default(),
                    ..InventoryProviderView::default()
                }
            }
        }
    }
}

pub type InventoryProvider = InventoryProviderView<'static>;

/// Catalog data for an inventory row's provider card, receiving hosts, and vendors.
#[derive(Default)]
pub struct InventoryProviderView<'a> {
    pub catalogued: bool,
    pub api_key: Option<&'a ApiKeyProvider>,
    pub token_key: Option<&'a TokenKeyProvider>,
    pub login_fusiform_provider_id: Option<&'static str>,
    pub login_hosts: Option<&'static [&'static str]>,
    pub serves: &'static [ModelVendor],
}

pub fn inventory_provider(id: &str, login_adapter: Option<&str>) -> InventoryProvider {
    legacy_inventory_provider(PROVIDER_CATALOG, id, login_adapter)
}

fn legacy_inventory_provider<'a>(
    catalog: ProviderCatalog<'a>,
    id: &str,
    login_adapter: Option<&str>,
) -> InventoryProviderView<'a> {
    let (entry, login_hosts) = catalog_lookup(catalog, id, login_adapter);
    InventoryProviderView {
        catalogued: entry.is_some(),
        api_key: match entry {
            Some(CatalogEntry::ApiKey(key)) => Some(key),
            _ => None,
        },
        token_key: None,
        login_fusiform_provider_id: match entry {
            Some(CatalogEntry::Login(login)) => login.fusiform_provider_id,
            _ => None,
        },
        login_hosts,
        serves: entry.map(CatalogEntry::serves).unwrap_or_default(),
    }
}

/// Resolve an API-key credential id, including labels, without matching login rows.
pub fn api_key_provider_for_credential(id: &str) -> Option<&'static ApiKeyProvider> {
    match catalog_match(id)? {
        CatalogEntry::ApiKey(entry) => Some(entry),
        CatalogEntry::Login(_) => None,
    }
}

/// Providers whose own guides send people to a host that shares no word with their name.
/// `ck auth login` prints the address, but the apps don't offer it as a button: nobody can
/// tell such a page from a forged one before typing a password there.
const KEY_PAGES_ON_UNRECOGNISABLE_HOSTS: &[&str] = &["agentrouter", "ainetcafe"];

/// Longest `note` in characters allowed above a provider's key field.
pub const MAX_KEY_NOTE_CHARS: usize = 200;

/// Sentences shown above the key field of an API-key row, keyed by `default_id`.
/// Only Google AI Studio's key carries one today: without billing, Google may use
/// what is sent to improve its products outside the EEA, Switzerland and the UK.
const API_KEY_NOTES: &[(&str, &str)] = &[(
    "apikey:google",
    "Without billing, Google may use what you send to improve its products, except in the EEA, Switzerland and the UK.",
)];

/// Whether `note` is safe to print on its own line above a key field: non-empty, at
/// most `MAX_KEY_NOTE_CHARS` characters, one line, no control characters, no
/// backticks and no links.
pub fn valid_key_note(note: &str) -> bool {
    !note.is_empty()
        && note.chars().count() <= MAX_KEY_NOTE_CHARS
        && !note.chars().any(char::is_control)
        && !note.contains('`')
        && !note.contains('\u{2028}')
        && !note.contains('\u{2029}')
        && !note.to_ascii_lowercase().contains("http")
}

impl ApiKeyProvider {
    /// One sentence shown above the key field as it is, or `None` when the row has
    /// no note or its note fails `valid_key_note`.
    pub fn note(&self) -> Option<&'static str> {
        API_KEY_NOTES
            .iter()
            .find(|(id, _)| *id == self.default_id)
            .map(|(_, note)| *note)
            .filter(|note| valid_key_note(note))
    }

    /// The page where a person makes a key, for a "Get a key" button. `None` when
    /// `dashboard_url` is only documentation or its host can't be recognised.
    pub fn key_page(&self) -> Option<&'static str> {
        let url = url::Url::parse(self.dashboard_url).ok()?;
        let is_documentation = |part: &str| {
            let part = part.to_ascii_lowercase();
            matches!(
                part.as_str(),
                "docs" | "doc" | "support" | "wiki" | "help" | "guide" | "guides"
            ) || [".md", ".html", ".txt"]
                .iter()
                .any(|end| part.ends_with(end))
        };
        let first_label = url.host_str()?.split('.').next()?;
        let page = url.scheme() == "https"
            && !is_documentation(first_label)
            && !url.path_segments()?.any(is_documentation)
            && !KEY_PAGES_ON_UNRECOGNISABLE_HOSTS.contains(&self.key);
        page.then_some(self.dashboard_url)
    }

    /// Convert dashboard input to the value consumers use with the row's auth scheme.
    pub fn key_for_storage<'a>(&self, input: &'a str) -> Result<Cow<'a, str>, &'static str> {
        match self.entry {
            KeyEntry::AsPasted => Ok(Cow::Borrowed(input.trim())),
            KeyEntry::BasicPair => {
                let pair = input.trim();
                let has_both_parts = pair
                    .split_once(':')
                    .is_some_and(|(user, password)| !user.is_empty() && !password.is_empty());
                if !has_both_parts || pair.chars().any(char::is_control) {
                    return Err("Paste the API key as username:password.");
                }
                use base64::{engine::general_purpose::STANDARD, Engine as _};
                Ok(Cow::Owned(STANDARD.encode(pair)))
            }
        }
    }

    /// Send the catalog's GET check without reading the reply's body, optionally
    /// capturing one response header.
    pub async fn probe_get(
        &self,
        transport: &dyn crate::refresh_adapters::HttpTransport,
        key: &str,
        response_header: Option<&str>,
    ) -> Result<crate::refresh_adapters::HttpProbeResponse, crate::refresh_adapters::RefreshError>
    {
        let (KeyValidation::GetEndpoint { url, extra_headers }, Some(auth)) =
            (&self.validation, self.auth)
        else {
            return Err(crate::refresh_adapters::RefreshError::Transport(
                "no authenticated GET probe for this provider".into(),
            ));
        };
        let value = auth.scheme.header_value(key);
        let mut headers = vec![(auth.header, value.as_ref())];
        headers.extend_from_slice(extra_headers);
        transport.probe_get(url, &headers, response_header).await
    }
}

/// Built-in static-key service for remote MCP servers, not a catalog login offering.
pub const MCP_REMOTE_SERVICE: &str = "mcp-remote";
const MAX_MCP_REMOTE_HOST_BYTES: usize = 55;

/// Identify the reserved id family without validating the label.
pub fn is_mcp_remote_key(id: &str) -> bool {
    id.strip_prefix("apikey:")
        .and_then(|name| name.split(':').next())
        == Some(MCP_REMOTE_SERVICE)
}

/// Check only the label shape. The consumer verifies the hash against its server address.
pub fn validate_mcp_remote_key_id(id: &str) -> Result<(), &'static str> {
    if !is_mcp_remote_key(id) {
        return Ok(());
    }
    let valid = id
        .splitn(3, ':')
        .nth(2)
        .and_then(|label| label.rsplit_once('-'))
        .is_some_and(|(host, hash)| {
            (1..=MAX_MCP_REMOTE_HOST_BYTES).contains(&host.len())
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && hash.len() == 8
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if !valid {
        return Err("Use mcp-remote:<host>-<8 lowercase hex>, with 1 to 55 ASCII letters, digits, dots, underscores or hyphens in the host part.");
    }
    Ok(())
}

/// The categories a credential is stamped with at creation.
///
/// Two kinds, and they answer different questions:
///
/// - A PURPOSE category (`llm-provider`, `data-warehouse`) says what a credential is FOR.
///   A consumer that needs any model provider grants on this.
/// - A NATIVE-FAMILY category (`<adapter>-native`) says whose PROTOCOL it speaks. A
///   consumer that sends tokens to one provider's own endpoints grants on this.
///
/// WHY BOTH EXIST. `llm-provider` covers sixteen credentials here; a consumer talking to
/// Anthropic's native endpoints can use four of them. Granting the purpose category to get
/// the four hands read authority over the other twelve, and no consumer-side filtering
/// reduces that — the capability is already issued. `serves` cannot substitute either: it
/// names the model vendors a credential can REACH, so `apikey:openrouter`,
/// `antigravity:google` and `oauth:cursor` all serve Anthropic models through protocols
/// that are not Anthropic's.
///
/// DERIVED FROM THE ID, NOT FROM THE RECORD, because stamping happens at creation and a
/// migration cannot decrypt. That is also why it covers FUTURE credentials with no
/// operator action: a new `oauth:anthropic:<account>` is stamped `anthropic-native` when
/// it is created. A static key gets no native category at all — it speaks no refresh
/// protocol, and inventing one would put `apikey:openrouter` in a family whose endpoints
/// would refuse it.
///
/// Underscores become hyphens because `valid_category_name` admits neither underscores nor
/// colons, so `github_app` stamps as `github-app-native`.
pub fn category_defaults(credential_id: &str) -> Vec<String> {
    if credential_id.starts_with("cookie:") {
        return vec!["browser-session".to_owned()];
    }
    if is_mcp_remote_key(credential_id) {
        return vec![CredentialCategory::Connector.as_str().to_owned()];
    }
    if let Some(row) = field_key_provider_for_credential(credential_id) {
        return row
            .categories
            .iter()
            .map(|category| category.as_str().to_owned())
            .collect();
    }
    let mut categories: Vec<String> = catalog_match(credential_id)
        .map(|entry| {
            entry
                .categories()
                .iter()
                .copied()
                .map(|category| CredentialCategory::as_str(category).to_owned())
                .collect()
        })
        .unwrap_or_default();
    if let Some(native) = native_family_category(credential_id) {
        categories.push(native);
    }
    categories
}

/// The `<adapter>-native` category for a credential that speaks a provider's own protocol,
/// or `None` for a static credential that speaks none.
///
/// Refuses to emit a name `valid_category_name` would reject rather than stamping
/// something the grant path cannot select on: a category nothing can name is worse than an
/// absent one, because it reads as coverage in `ck auth categories` and reaches nothing.
pub fn native_family_category(credential_id: &str) -> Option<String> {
    let parsed = crate::credential_id::parse_credential_id(credential_id);
    // THE METHOD MUST BE EXPLICIT. `default_refresh_adapter` treats a MISSING method as
    // legacy oauth, which is right for resolving an adapter on an old record and wrong
    // here: it would stamp `apple:notes` as `notes-native`, inventing a protocol family
    // for a static credential whose method we simply do not recognise. Claiming a
    // credential speaks someone's protocol is a claim that must come from a method we
    // actually parsed.
    let method = parsed.method?;
    let adapter =
        crate::credential_id::default_refresh_adapter(Some(method), parsed.provider.as_str())?;
    let candidate = format!("{}-native", adapter.replace('_', "-"));
    valid_category_name(&candidate).then_some(candidate)
}

pub fn serves_for(credential_id: &str) -> &'static [ModelVendor] {
    catalog_match(credential_id)
        .map(CatalogEntry::serves)
        .unwrap_or_default()
}

/// The catalog provider ids a fresh `ck auth login` or `put` stores when the operator
/// passes no `--provider-id`.
///
/// Labeled accounts share their provider's default through the same catalog
/// match that stamps categories, not through string matching on the id.
pub fn default_provider_ids(credential_id: &str) -> &'static [&'static str] {
    match catalog_match(credential_id) {
        Some(CatalogEntry::ApiKey(entry)) => entry.default_provider_ids,
        Some(CatalogEntry::Login(entry)) => entry.default_provider_ids,
        None => &[],
    }
}

/// The service name, not a routing provider id, from the category catalog match.
pub fn provider(credential_id: &str) -> Option<&'static str> {
    if let Some(row) = field_key_provider_for_credential(credential_id) {
        return Some(row.key);
    }
    match catalog_match(credential_id)? {
        CatalogEntry::ApiKey(entry) => Some(entry.key),
        CatalogEntry::Login(entry) => Some(entry.key),
    }
}

/// Connector labels use the same boundary-aware matcher as catalog defaults.
pub fn connector_metadata(id: &str) -> (Option<&'static str>, Option<&'static str>) {
    match catalog_match(id) {
        Some(CatalogEntry::ApiKey(entry)) => (Some(entry.display_name), None),
        Some(CatalogEntry::Login(entry)) => {
            (entry.connector_display_name, entry.connector_category)
        }
        None => (None, None),
    }
}

pub fn credential_type(credential_id: &str) -> &'static str {
    use crate::credential_id::AuthMethod;
    let method = credential_id.split(':').next().unwrap_or_default();
    match AuthMethod::from_segment(method) {
        Some(
            AuthMethod::Oauth | AuthMethod::Antigravity | AuthMethod::Chatgpt | AuthMethod::Copilot,
        ) => "oauth",
        Some(method) => method.as_str(),
        None if method == "apple" => "apple",
        None => "unknown",
    }
}

pub fn valid_category_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

#[cfg(test)]
mod media_tests;

#[cfg(test)]
mod tests {
    /// Exactly the logins whose sign-in takes the person's client id and secret
    /// declare `own_client`, so the sign-in lists mark nothing the start would not
    /// ask a client for.
    #[test]
    fn own_client_marks_exactly_the_logins_that_take_the_persons_client() {
        let marked: Vec<&str> = super::LOGIN_PROVIDERS
            .iter()
            .filter(|entry| entry.own_client)
            .map(|entry| entry.key)
            .collect();
        assert_eq!(marked, ["google-workspace", "slack"]);
        for entry in super::LOGIN_PROVIDERS {
            assert_eq!(
                entry.own_client,
                crate::own_client::Provider::parse(entry.key).is_some(),
                "{}",
                entry.key
            );
        }
    }

    #[test]
    fn mcp_remote_key_label_accepts_55_host_bytes_and_refuses_56() {
        for (host, valid) in [
            ("".to_owned(), false),
            ("Z".to_owned(), true),
            ("MiX_0.ed-host".to_owned(), true),
            ("a".repeat(55), true),
            ("a".repeat(56), false),
            ("é".to_owned(), false),
        ] {
            let id = format!("apikey:mcp-remote:{host}-0123abcd");
            assert_eq!(
                super::validate_mcp_remote_key_id(&id).is_ok(),
                valid,
                "{id}"
            );
        }
        assert!(super::validate_mcp_remote_key_id("apikey:mcp-remote-other").is_ok());
    }

    #[test]
    fn hosted_mcp_catalog_pins_both_profiles_and_keeps_receiving_hosts_separate() {
        for (key, name, id, issuer, host, scopes) in [
            (
                "notion",
                "Notion",
                "oauth:notion",
                "https://mcp.notion.com",
                "mcp.notion.com",
                &["default"][..],
            ),
            (
                "linear",
                "Linear",
                "oauth:linear",
                "https://mcp.linear.app",
                "mcp.linear.app",
                &["read", "write"][..],
            ),
        ] {
            let wire = login_provider(key).unwrap();
            let ExchangeWire::HostedMcp(profile) = wire.exchange else {
                panic!("expected hosted MCP")
            };
            let labeled = format!("{id}:work");
            assert_eq!(wire.default_id, id);
            assert_eq!(wire.adapter_name, "hosted-mcp");
            assert_eq!(wire.connector_display_name, Some(name));
            assert_eq!(wire.connector_category, Some("connector"));
            assert_eq!(wire.categories, [CredentialCategory::Connector]);
            assert!(category_defaults(&labeled)
                .iter()
                .any(|value| value == "connector"));
            assert_eq!(default_provider_ids(&labeled), [key]);
            assert_eq!(profile.issuer, issuer);
            assert_eq!(profile.host, host);
            assert_eq!(
                profile.metadata_url,
                format!("{issuer}/.well-known/oauth-authorization-server")
            );
            assert_eq!(profile.resource, format!("{issuer}/mcp"));
            assert_eq!(wire.scopes, scopes);
            assert_eq!(wire.hosts, [host]);
            for record_id in [id, &labeled] {
                assert_eq!(
                    login_hosts(record_id, "hosted-mcp"),
                    Some([host].as_slice())
                );
            }
            assert_eq!(
                inventory_provider(&labeled, Some("hosted-mcp")).login_hosts,
                Some([host].as_slice())
            );
        }
        assert_eq!(
            inventory_provider("oauth:xai", Some("hosted-mcp")).login_hosts,
            None
        );
        assert_eq!(login_hosts("oauth:xai", "hosted-mcp"), None);
    }

    #[test]
    fn existing_login_adapter_hosts_do_not_depend_on_the_record_id() {
        for (adapter, hosts) in [
            ("anthropic", &["api.anthropic.com"][..]),
            ("openai", &["chatgpt.com"]),
            ("xai", &["api.x.ai"]),
            ("meta", &["api.meta.ai"]),
            (
                "antigravity",
                &[
                    "cloudcode-pa.googleapis.com",
                    "daily-cloudcode-pa.googleapis.com",
                ],
            ),
            ("github-copilot", &[]),
            ("kimi", &[]),
            ("google", &[]),
            ("cursor", &[]),
            ("github_app", &[]),
            ("devin", &[]),
            ("snowflake", &[]),
            ("digitalocean", &[]),
        ] {
            let hosts = (!hosts.is_empty()).then_some(hosts);
            for id in ["oauth:notion", "oauth:linear:work"] {
                assert_eq!(login_hosts(id, adapter), hosts, "{adapter}");
                assert_eq!(
                    inventory_provider(id, Some(adapter)).login_hosts,
                    hosts,
                    "{adapter}"
                );
            }
        }
    }

    #[test]
    fn fusiform_catalog_has_no_unreviewed_gaps() {
        let missing: Vec<_> = missing_fusiform_providers()
            .into_iter()
            .map(|provider| provider.id.as_str())
            .collect();
        assert_eq!(missing, Vec::<&str>::new());
    }

    #[test]
    fn fusiform_kimi_search_offering_preserves_the_model_key_identity() {
        let row = api_key_provider("kimi-for-coding").unwrap();
        assert_eq!(row.fusiform_provider_id, Some("kimi-code-plan-global"));
        assert_eq!(row.default_provider_ids, ["kimi-code-plan-global"]);
        assert_eq!(row.hosts, ["api.kimi.ai", "api.kimi.com"]);
        assert_eq!(row.categories, LLM_AND_WEB_SEARCH);
        assert!(FUSIFORM_PROVIDER_SKIPS.contains(&(
            "kimi-for-coding",
            "a web-search offering served by an existing model key row, which keeps its model identity",
        )));

        let published: serde_json::Value =
            serde_json::from_slice(crate::fusiform_providers::FUSIFORM_PROVIDERS_JSON).unwrap();
        let search = published["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == "kimi-for-coding")
            .unwrap();
        assert_eq!(
            search,
            &serde_json::json!({
                "id": "kimi-for-coding",
                "name": "Kimi Code",
                "doc": "https://www.kimi.com/code/docs/kimi-code/membership.html",
                "source": "hand_kept",
                "kind": "web_search",
                "env": [],
                "output_modalities": [],
            })
        );
    }

    #[test]
    fn fusiform_gaps_exclude_any_carried_id_and_reviewed_skips() {
        let mut providers = crate::fusiform_providers::fusiform_providers()[..4].to_vec();
        for (provider, id) in providers
            .iter_mut()
            .zip(["z-gap", "covered", "skipped", "a-gap"])
        {
            provider.id = id.to_owned();
        }
        let mut pending = API_KEY_PROVIDERS[0];
        pending.fusiform_provider_id = None;
        // Neither a matching row key nor routing defaults stand in for the display id.
        pending.key = "z-gap";
        pending.default_provider_ids = &["a-gap"];
        let mut carried = API_KEY_PROVIDERS[0];
        carried.fusiform_provider_id = Some("covered");
        carried.default_provider_ids = &[];
        let rows = [pending, carried, carried];
        let missing = uncovered_fusiform_providers(&providers, &rows, &[("skipped", "OAuth only")]);
        assert_eq!(
            missing
                .iter()
                .map(|provider| provider.id.as_str())
                .collect::<Vec<_>>(),
            ["a-gap", "z-gap"]
        );
        assert!(uncovered_fusiform_providers(&[], &rows, &[]).is_empty());
    }

    fn assert_published_fusiform_ids<'a>(rows: impl Iterator<Item = (&'a str, &'a str)>) {
        let published_ids: std::collections::BTreeSet<_> =
            crate::fusiform_providers::fusiform_providers()
                .iter()
                .map(|provider| provider.id.as_str())
                .collect();
        for (key, id) in rows {
            assert!(
                published_ids.contains(id),
                "{key} names an unknown Fusiform provider id: {id}"
            );
        }
    }

    fn assert_api_key_fusiform_ids(
        rows: &[ApiKeyProvider],
        pending: &[(&str, &str)],
        non_model: &[&str],
    ) {
        let mut pending_keys = std::collections::BTreeSet::new();
        for &(key, reason) in pending {
            assert!(pending_keys.insert(key), "duplicate pending row: {key}");
            assert!(
                matches!(
                    reason,
                    "pending_fusiform_decision" | "search_service_pending_ruling"
                ),
                "{key} has an unknown Fusiform pending reason: {reason}"
            );
            let Some(row) = rows.iter().find(|row| row.key == key) else {
                panic!("pending Fusiform row is not in the catalog: {key}");
            };
            assert!(
                row.fusiform_provider_id.is_none(),
                "pending Fusiform row already has an id: {key}"
            );
        }
        for &key in non_model {
            assert!(
                pending_keys.insert(key),
                "duplicate or pending non-model connector: {key}"
            );
            let row = rows
                .iter()
                .find(|row| row.key == key)
                .unwrap_or_else(|| panic!("non-model connector is not in the catalog: {key}"));
            assert!(
                row.fusiform_provider_id.is_none(),
                "non-model connector already has an id: {key}"
            );
            assert_eq!(
                row.categories,
                &[CredentialCategory::Connector],
                "non-model row is not a connector: {key}"
            );
            assert!(
                row.serves.is_empty(),
                "non-model connector serves models: {key}"
            );
        }
        for row in rows.iter().filter(|row| row.fusiform_provider_id.is_none()) {
            assert!(
                pending_keys.contains(row.key),
                "{} has no Fusiform provider id and is not pending",
                row.key
            );
        }
        assert_published_fusiform_ids(
            rows.iter()
                .filter_map(|row| row.fusiform_provider_id.map(|id| (row.key, id))),
        );
    }

    #[test]
    fn api_key_rows_reference_published_fusiform_providers() {
        assert_api_key_fusiform_ids(
            API_KEY_PROVIDERS,
            PENDING_FUSIFORM_PROVIDER_IDS,
            NON_MODEL_CONNECTOR_KEYS,
        );
    }

    #[test]
    fn pagerduty_key_is_a_regional_connector() {
        let row = api_key_provider("pagerduty").expect("PagerDuty key row");
        assert_eq!(row.default_id, "apikey:pagerduty");
        assert_eq!(row.display_name, "PagerDuty");
        assert_eq!(row.categories, &[CredentialCategory::Connector]);
        assert_eq!(category_defaults("apikey:pagerduty"), ["connector"]);
        assert_eq!(category_defaults("apikey:pagerduty:work"), ["connector"]);
        assert_eq!(
            row.hosts,
            &[
                "api.eu.pagerduty.com",
                "api.pagerduty.com",
                "mcp.eu.pagerduty.com",
                "mcp.pagerduty.com"
            ]
        );
        assert!(row.auth.is_none());
        assert!(row.fusiform_provider_id.is_none());
        assert!(matches!(row.validation, KeyValidation::Unvalidated { .. }));
    }

    #[test]
    fn github_key_is_a_connector_with_a_filled_in_read_only_token_form() {
        let row = api_key_provider("github").expect("GitHub key row");
        assert_eq!(row.default_id, "apikey:github");
        assert_eq!(row.display_name, "GitHub");
        assert_eq!(row.categories, &[CredentialCategory::Connector]);
        for id in ["apikey:github", "apikey:github:work"] {
            assert_eq!(category_defaults(id), ["connector"], "{id}");
            assert_eq!(
                api_key_provider_for_credential(id).map(|row| row.key),
                Some("github"),
                "{id}"
            );
        }
        assert_eq!(row.hosts, &["api.github.com"]);
        assert_eq!(row.auth, Some(BEARER_AUTH));
        assert!(row.fusiform_provider_id.is_none());
        assert_eq!(
            row.validation,
            KeyValidation::GithubUser {
                url: "https://api.github.com/user"
            }
        );

        let form = url::Url::parse(row.dashboard_url).unwrap();
        assert_eq!(form.host_str(), Some("github.com"));
        assert_eq!(form.path(), "/settings/personal-access-tokens/new");
        let fields: Vec<_> = form.query_pairs().into_owned().collect();
        assert_eq!(
            fields,
            [
                ("name", "CortexKit"),
                ("description", "Read-only access for CortexKit"),
                ("issues", "read"),
                ("pull_requests", "read"),
                ("contents", "read"),
                ("actions", "read"),
                ("expires_in", "365"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        );
    }

    /// People type a password on these pages. A new row whose host shares no word with the
    /// provider's name fails here until somebody has checked who runs it.
    #[test]
    fn key_pages_are_on_a_host_the_provider_is_known_by() {
        const CHECKED: &[(&str, &str)] = &[
            // Alibaba Cloud's own domain.
            ("alibaba-cn", "bailian.console.aliyun.com"),
            ("alibaba-coding-plan-cn", "bailian.console.aliyun.com"),
            ("alibaba-token-plan-cn", "bailian.console.aliyun.com"),
            // Ant Group's Ling models.
            ("bailing", "chat.ant-ling.com"),
            // Moonshot AI's Kimi platform.
            ("moonshotai-cn", "platform.kimi.com"),
            // OVHcloud's customer area.
            ("ovhcloud", "www.ovh.com"),
            // Pioneer's own llms.txt sends people to Fastino.
            ("pioneer", "agent.fastino.ai"),
            // Baidu's cloud console.
            ("qianfan", "console.bce.baidu.com"),
            // RunAnywhere makes Wally.
            ("wally", "console.runanywhere.ai"),
            // Zhipu AI's own platform.
            ("zhipu-coding-plan", "bigmodel.cn"),
            ("zhipuai", "bigmodel.cn"),
        ];
        let words = |text: &str| -> Vec<String> {
            text.to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|word| word.len() > 2)
                .map(str::to_owned)
                .collect()
        };
        let mut unchecked = Vec::new();
        let mut listed = 0;
        for row in API_KEY_PROVIDERS {
            let Some(page) = row.key_page() else { continue };
            let url = url::Url::parse(page).unwrap();
            let host = url.host_str().unwrap();
            let plain: String = host.chars().filter(char::is_ascii_alphanumeric).collect();
            let known = words(row.key)
                .iter()
                .chain(&words(row.display_name))
                .filter(|word| !matches!(word.as_str(), "api" | "key" | "the" | "platform"))
                .any(|word| plain.contains(word.as_str()))
                || plain.contains(&row.key.replace('-', ""));
            if known {
                continue;
            }
            if CHECKED.contains(&(row.key, host)) {
                listed += 1;
            } else {
                unchecked.push((row.key, host.to_owned()));
            }
        }
        assert!(unchecked.is_empty(), "check who runs these: {unchecked:?}");
        assert_eq!(listed, CHECKED.len(), "a checked entry is no longer needed");
    }

    #[test]
    fn a_key_page_is_never_documentation_or_an_unrecognisable_host() {
        for (key, page) in [
            ("openai", Some("https://platform.openai.com/api-keys")),
            ("zerogpu", None),        // documentation
            ("stepping-stone", None), // a wiki
            ("agentrouter", None),
            ("ainetcafe", None),
        ] {
            assert_eq!(api_key_provider(key).unwrap().key_page(), page, "{key}");
        }
        assert!(api_key_provider("github").unwrap().key_page().is_some());
    }

    #[test]
    fn google_api_key_row_has_the_exact_note_and_every_other_row_has_none() {
        const GOOGLE_NOTE: &str = "Without billing, Google may use what you send to improve its products, except in the EEA, Switzerland and the UK.";
        let google = api_key_provider("google").unwrap();
        assert_eq!(google.default_id, "apikey:google");
        assert_eq!(
            google.key_page(),
            Some("https://aistudio.google.com/apikey")
        );
        assert_eq!(google.note(), Some(GOOGLE_NOTE));
        assert!(valid_key_note(GOOGLE_NOTE));
        assert_eq!(
            api_key_provider_for_credential("apikey:google").and_then(ApiKeyProvider::note),
            Some(GOOGLE_NOTE)
        );
        assert_eq!(
            api_key_provider_for_credential("apikey:google:work").and_then(ApiKeyProvider::note),
            Some(GOOGLE_NOTE)
        );

        for row in API_KEY_PROVIDERS {
            if row.key != "google" {
                assert_eq!(row.note(), None, "{}", row.default_id);
            }
        }
        assert_eq!(API_KEY_NOTES.len(), 1);
        for (id, note) in API_KEY_NOTES {
            assert!(api_key_provider_for_credential(id).is_some(), "{id}");
            assert!(valid_key_note(note), "{id}");
        }
    }

    #[test]
    fn key_note_accepts_200_characters_and_refuses_201() {
        assert!(valid_key_note(&"a".repeat(199)));
        assert!(valid_key_note(&"a".repeat(MAX_KEY_NOTE_CHARS)));
        assert!(!valid_key_note(&"a".repeat(MAX_KEY_NOTE_CHARS + 1)));
        // The limit counts characters, not UTF-8 bytes.
        let multibyte = "é".repeat(MAX_KEY_NOTE_CHARS);
        assert_eq!(multibyte.len(), 2 * MAX_KEY_NOTE_CHARS);
        assert!(valid_key_note(&multibyte));
        assert!(!valid_key_note(&"é".repeat(MAX_KEY_NOTE_CHARS + 1)));
    }

    #[test]
    fn key_note_refuses_control_characters_backticks_links_and_empty() {
        for bad in [
            "",
            "two\nlines",
            "carriage\rreturn",
            "tab\there",
            "nul\0byte",
            "escape\u{1b}char",
            "delete\u{7f}char",
            "separator\u{2028}char",
            "paragraph\u{2029}char",
            "a `code` span",
            "`",
            "http",
            "https",
            "HTTP://",
            "go to http there",
        ] {
            assert!(!valid_key_note(bad), "accepted {bad:?}");
        }
        // Near-miss prose without links or control characters still passes.
        assert!(valid_key_note("No links, no code spans, plain words."));
    }

    #[test]
    fn github_key_does_not_take_over_other_github_credentials() {
        for (id, service) in [
            ("copilot:github", Some("github-copilot")),
            ("copilot:github:work", Some("github-copilot")),
            ("github_app:github", None),
            ("oauth:github", None),
            ("apikey:github-copilot", None),
            ("apikey:githubx", None),
        ] {
            assert_eq!(provider(id), service, "{id}");
            assert!(api_key_provider_for_credential(id).is_none(), "{id}");
            assert!(
                !category_defaults(id).contains(&"connector".to_owned()),
                "{id}"
            );
        }
        assert!(login_provider("github").is_none());
    }

    #[test]
    #[should_panic(expected = "non-model row is not a connector")]
    fn fusiform_non_model_exemption_rejects_model_rows() {
        let mut row = API_KEY_PROVIDERS[0];
        row.fusiform_provider_id = None;
        assert_api_key_fusiform_ids(&[row], &[], &[row.key]);
    }

    #[test]
    fn fusiform_provider_id_inventory_matches_catalog_rows() {
        // Voyage has no joined id in the vendored catalog yet; the inventory will
        // include it once its catalog row carries the published id.
        let expected: BTreeSet<_> = API_KEY_PROVIDERS
            .iter()
            .filter_map(|row| row.fusiform_provider_id)
            .chain(
                LOGIN_PROVIDERS
                    .iter()
                    .filter_map(|row| row.fusiform_provider_id),
            )
            .collect();
        let (header, listed) = include_str!("../../../../docs/fusiform-provider-ids.txt")
            .split_once('\n')
            .expect("Fusiform provider ID inventory needs a comment header");
        assert!(header.starts_with("# "), "expected a comment header");
        let canonical = expected
            .iter()
            .map(|id| format!("{id}\n"))
            .collect::<String>();
        let actual: BTreeSet<_> = listed.lines().collect();
        assert!(
            listed == canonical,
            "Fusiform provider ID inventory must be sorted, unique and newline-terminated; missing: {:?}; extra: {:?}",
            expected.difference(&actual).collect::<Vec<_>>(),
            actual.difference(&expected).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn login_rows_reference_published_fusiform_providers() {
        assert_published_fusiform_ids(
            LOGIN_PROVIDERS
                .iter()
                .filter_map(|row| row.fusiform_provider_id.map(|id| (row.key, id))),
        );
    }

    #[test]
    #[should_panic(expected = "names an unknown Fusiform provider id")]
    fn api_key_rows_reject_unknown_fusiform_provider_ids() {
        let mut row = API_KEY_PROVIDERS[0];
        row.fusiform_provider_id = Some("not-a-published-fusiform-provider");
        assert_api_key_fusiform_ids(&[row], &[], &[]);
    }

    #[test]
    #[should_panic(expected = "has no Fusiform provider id and is not pending")]
    fn api_key_rows_reject_missing_fusiform_ids_unless_pending() {
        let mut row = API_KEY_PROVIDERS[0];
        row.fusiform_provider_id = None;
        assert_api_key_fusiform_ids(&[row], &[], &[]);
    }

    #[test]
    #[should_panic(expected = "pending Fusiform row already has an id")]
    fn api_key_rows_reject_mapped_fusiform_ids_in_pending_list() {
        assert_api_key_fusiform_ids(
            std::slice::from_ref(&API_KEY_PROVIDERS[0]),
            &[("kiro", "pending_fusiform_decision")],
            &[],
        );
    }

    #[test]
    #[should_panic(expected = "pending Fusiform row is not in the catalog")]
    fn api_key_rows_reject_unknown_keys_in_fusiform_pending_list() {
        assert_api_key_fusiform_ids(
            API_KEY_PROVIDERS,
            &[("not-a-catalog-key", "pending_fusiform_decision")],
            &[],
        );
    }

    #[test]
    fn api_key_fusiform_ids_preserve_product_and_shared_provider_identities() {
        for (key, fusiform_id) in [
            ("zai", "zai-coding-plan"),
            ("together", "togetherai"),
            ("moonshot", "moonshotai"),
            ("anthropic", "anthropic"),
            ("abliteration", "abliteration-ai"),
            ("charm-hyper", "hyper"),
            ("cline-pass", "cline-pass"),
            ("firepass", "fireworks-fire-pass"),
            ("fireworks-ai", "fireworks-ai"),
            ("gmi-cloud", "gmicloud"),
            ("meta", "meta"),
            ("minimax-code", "minimax-coding-plan"),
            ("minimax-code-cn", "minimax-cn-coding-plan"),
            ("nanogpt", "nano-gpt"),
            ("novita", "novita-ai"),
            ("opencode-zen", "opencode"),
            ("umans", "umans-ai-coding-plan"),
            ("vercel-ai-gateway", "vercel"),
            ("wafer-serverless", "wafer.ai"),
            ("zhipu-coding-plan", "zhipuai-coding-plan"),
            ("kimi-for-coding", "kimi-code-plan-global"),
            ("kiro", "kiro"),
            ("qianfan", "qianfan"),
            ("qwen-portal", "qwen-portal"),
            ("typesafe", "typesafe"),
            ("yolo-auto", "yolo-auto"),
            ("singularityapi-dev", "singularityapi"),
            ("singularityapi-tech", "singularityapi-reserved"),
        ] {
            let Some(row) = api_key_provider(key) else {
                panic!("missing catalog row: {key}");
            };
            match row.fusiform_provider_id {
                Some(id) => assert_eq!(id, fusiform_id, "{key}"),
                None => panic!("{key} has no published Fusiform id"),
            }
        }
    }

    #[test]
    fn search_rows_match_their_published_fusiform_offerings() {
        let providers = crate::fusiform_providers::fusiform_providers();
        for (key, name, doc_host) in [
            ("brave", "Brave Search", "api-dashboard.search.brave.com"),
            ("exa", "Exa", "exa.ai"),
            ("firecrawl", "Firecrawl", "docs.firecrawl.dev"),
            ("jina", "Jina AI", "docs.jina.ai"),
            ("kagi", "Kagi", "kagi.com"),
            ("parallel", "Parallel", "docs.parallel.ai"),
            ("searxng", "SearXNG", "docs.searxng.org"),
            ("tavily", "Tavily", "docs.tavily.com"),
            ("tinyfish", "TinyFish", "docs.tinyfish.ai"),
        ] {
            let row = api_key_provider(key).unwrap();
            assert_eq!(row.fusiform_provider_id, Some(key), "{key}");
            let published = providers
                .iter()
                .find(|provider| Some(provider.id.as_str()) == row.fusiform_provider_id)
                .unwrap();
            assert_eq!(published.name, name, "{key}");
            let doc = url::Url::parse(&published.doc).unwrap();
            assert_eq!(doc.domain(), Some(doc_host), "{key}");
            assert_eq!(category_defaults(row.default_id), ["web-search"], "{key}");
        }
    }

    #[test]
    fn media_rows_match_their_published_fusiform_offerings() {
        let providers = crate::fusiform_providers::fusiform_providers();
        // Each media row carries its same-named published Fusiform id, so the
        // routing gate resolves the row's own id to itself. The display name is
        // the vendor's own name, except where people know the product by another
        // name: FLUX, LTX and Magnific stay as search aids.
        for (key, name, display_name) in [
            ("bfl", "Black Forest Labs", "Black Forest Labs (FLUX)"),
            ("stability", "Stability AI", "Stability AI"),
            ("recraft", "Recraft", "Recraft"),
            ("leonardo", "Leonardo.Ai", "Leonardo.Ai"),
            ("krea", "Krea", "Krea"),
            ("freepik", "Magnific", "Freepik (Magnific)"),
            ("photoroom", "Photoroom", "Photoroom"),
            ("runway", "Runway", "Runway"),
            ("luma", "Luma", "Luma"),
            ("pika", "Pika", "Pika"),
            ("hedra", "Hedra", "Hedra"),
            ("heygen", "HeyGen", "HeyGen"),
            ("d-id", "D-ID", "D-ID"),
            ("synthesia", "Synthesia", "Synthesia"),
            ("tavus", "Tavus", "Tavus"),
            ("pixverse", "PixVerse", "PixVerse"),
            ("vidu", "Vidu", "Vidu"),
            ("higgsfield", "Higgsfield", "Higgsfield"),
            ("ltx", "Lightricks", "Lightricks (LTX)"),
            ("sync", "Sync Labs", "Sync Labs"),
            ("wavespeed", "WaveSpeedAI", "WaveSpeedAI"),
            ("segmind", "Segmind", "Segmind"),
            ("runware", "Runware", "Runware"),
            ("cartesia", "Cartesia", "Cartesia"),
            ("deepgram", "Deepgram", "Deepgram"),
            ("assemblyai", "AssemblyAI", "AssemblyAI"),
            ("speechmatics", "Speechmatics", "Speechmatics"),
            ("revai", "Rev AI", "Rev AI"),
            ("gladia", "Gladia", "Gladia"),
            ("soniox", "Soniox", "Soniox"),
            ("resemble", "Resemble AI", "Resemble AI"),
            ("fish-audio", "Fish Audio", "Fish Audio"),
            ("murf", "Murf", "Murf"),
            ("inworld", "Inworld", "Inworld"),
            ("rime", "Rime", "Rime"),
            ("speechify", "Speechify", "Speechify"),
            ("topaz", "Topaz Labs", "Topaz Labs"),
            ("removebg", "remove.bg", "remove.bg"),
            ("bria", "Bria", "Bria"),
            ("mureka", "Mureka", "Mureka"),
            ("beatoven", "Beatoven.ai", "Beatoven.ai"),
            ("soundverse", "Soundverse", "Soundverse"),
            ("soundraw", "SOUNDRAW", "SOUNDRAW"),
            ("loudly", "Loudly", "Loudly"),
            ("ideogram", "Ideogram", "Ideogram"),
            ("wellsaid", "WellSaid Labs", "WellSaid Labs"),
        ] {
            let row = api_key_provider(key).unwrap();
            assert_eq!(row.fusiform_provider_id, Some(key), "{key}");
            assert_eq!(row.default_provider_ids, [key], "{key}");
            let published = providers
                .iter()
                .find(|provider| provider.id == key)
                .unwrap();
            assert_eq!(published.name, name, "{key}");
            assert_eq!(published.source, "hand_kept", "{key}");
            assert_eq!(row.display_name, display_name, "{key}");
        }
    }

    #[test]
    fn api_key_fusiform_ids_match_offering_host_domains() {
        fn provider_domain(host: &str) -> &str {
            let Some(subdomains) = host.rsplitn(3, '.').nth(2) else {
                return host;
            };
            &host[subdomains.len() + 1..]
        }

        const EXEMPTIONS: &[(&str, &str)] = &[
            ("byteplus", "BytePlus documents ModelArk on byteplus.com; its data plane uses bytepluses.com"),
            ("searxng", "SearXNG is self-hosted, with no fixed receiving host; its published name is checked separately"),
            ("kiro", "Kiro keys are sent to Amazon Q endpoints"),
            ("google", "AI Studio uses Google's separate API domain"),
            (
                "qianfan",
                "Baidu hosts Qianfan APIs on baidubce.com, not baidu.com",
            ),
            (
                "qwen-portal",
                "Qwen documents the portal on qwenlm.github.io; keys go to portal.qwen.ai",
            ),
            (
                "siliconflow-cn",
                "China API and provider documentation use different domains",
            ),
            (
                "minimax-code-cn",
                "China plan documentation and API use different MiniMax domains",
            ),
            (
                "vercel-ai-gateway",
                "Fusiform links GitHub documentation; gateway requests use vercel.sh",
            ),
            (
                "ainetcafe",
                "ainetcafe's guides send K3 keys to its API host, microquickjs.com",
            ),
            (
                "alibaba",
                "Alibaba Cloud documents Model Studio on alibabacloud.com; APIs use aliyuncs.com",
            ),
            (
                "alibaba-cn",
                "Alibaba Cloud documents Model Studio on alibabacloud.com; APIs use aliyuncs.com",
            ),
            (
                "alibaba-coding-plan",
                "Alibaba Cloud documents Coding Plan on alibabacloud.com; APIs use aliyuncs.com",
            ),
            (
                "alibaba-coding-plan-cn",
                "Alibaba Cloud documents Coding Plan on aliyun.com; APIs use aliyuncs.com",
            ),
            (
                "alibaba-token-plan",
                "Alibaba Cloud documents Token Plan on alibabacloud.com; APIs use aliyuncs.com",
            ),
            (
                "alibaba-token-plan-cn",
                "Alibaba Cloud documents Token Plan on alibabacloud.com; APIs use aliyuncs.com",
            ),
            (
                "bothub",
                "Bothub documents its API on bothub.ru; keys go to openai.bothub.chat",
            ),
            (
                "digitalocean",
                "DigitalOcean documents serverless inference on digitalocean.com; it runs on do-ai.run",
            ),
            (
                "edenai",
                "Eden AI documents its API on edenai.co; keys go to edenai.run",
            ),
            (
                "google-vertex",
                "Google documents Vertex AI on google.com; APIs use googleapis.com",
            ),
            (
                "io-net",
                "io.net documents IO Intelligence on io.net; its API runs on io.solutions",
            ),
            (
                "klokintegration",
                "Klok documents its API on klokintegration.se; keys go to the fixed ipaas.se gateway hosts",
            ),
            (
                "minimax-cn",
                "China API documentation uses minimaxi.com; the documented API runs on minimax.cn",
            ),
            (
                "mixlayer",
                "Mixlayer documents its API on mixlayer.com; inference uses mixlayer.ai",
            ),
            (
                "ovhcloud",
                "OVHcloud documents AI Endpoints on ovhcloud.com; inference uses the shared ovh.net host",
            ),
            (
                "pioneer",
                "Pioneer's documentation now directs API keys to Fastino's api.fastino.ai",
            ),
            (
                "prime",
                "Prime Intellect documents its inference API on the separate pinference.ai domain",
            ),
            (
                "qiniu-ai",
                "Qiniu documents its AI API on qiniu.com; keys go to api.qnaigc.com",
            ),
            (
                "salad-cloud",
                "Salad documents AI Gateway on salad.com; gateway keys go to ai.salad.cloud",
            ),
            (
                "standardcompute",
                "Standard Compute documents its API on standardcompute.com; keys go to stdcmpt.com",
            ),
            (
                "submodel",
                "Submodel documents InstaGen on GitBook; its guides send keys to submodel.ai and clawplay.world",
            ),
            (
                "thinkingmachines",
                "Thinking Machines documents Tinker on thinkingmachines.ai; inference uses thinkingmachines.dev",
            ),
            (
                "tokengo",
                "TokenGo's quickstart sends its keys to api.thorbase.com",
            ),
            (
                "volcengine",
                "Volcengine documents Ark on volcengine.com; its data plane uses volces.com",
            ),
            (
                "scaleway",
                "Scaleway documents Generative APIs on scaleway.com; keys go to api.scaleway.ai",
            ),
            (
                "stackit",
                "STACKIT documents model serving on stackit.cloud; its shared API uses onstackit.cloud",
            ),
            (
                "volcengine-coding-plan",
                "Volcengine documents Coding Plan on volcengine.com; its data plane uses volces.com",
            ),
            ("frequency", "Frequency documents its standalone LLM on miraiminds.co and serves it at llm.scalefrequency.com"),
            ("huawei-maas", "Huawei Cloud documents MaaS on huaweicloud.com; its OpenAI-compatible endpoint uses modelarts-maas.com"),
            ("hubris", "Hubris redirects its published hubris.pw documentation to hubris.pro; its inference API now uses api.hubris.pro"),
            ("klingai", "Kling documents its API on kling.ai; the global API uses api-singapore.klingai.com"),
            ("lithosai", "LithosAI documents its API on lithosai.com; inference uses api.lithosai.cloud"),
            ("stepping-stone", "stepping stone documents the service on stepping-stone.ch and uses llm.stoney-cloud.com for AI on Demand"),
            ("uplinkswitch", "UplinkSwitch publishes docs on uplinkswitch.ai and documents the gateway on uplinkswitch.com"),
            ("zerogpu", "ZeroGPU now publishes its docs and inference endpoint under the HeroGPU name at herogpu.com"),
            ("crusoe", "Crusoe moved its serverless inference docs to crusoe.ai; keys still go to api.inference.crusoecloud.com"),
            ("liquid", "Liquid Inference rebranded to Architect Inference at liquidinference.ai; keys still go to router.inference.ai.exchange"),
            ("moonshot", "Moonshot moved its platform docs to kimi.ai; keys still go to api.moonshot.ai"),
            ("moonshotai-cn", "Moonshot moved its China platform docs to kimi.com; keys still go to api.moonshot.cn"),
            ("runinfra", "RunInfra moved its docs to rightnowai.co; keys still go to api.runinfra.ai"),
            ("wandb", "W&B inference docs moved to CoreWeave; keys still go to api.inference.wandb.ai"),
            ("gnani", "Gnani documents its Evon API on gnani.ai; keys go to api.vachana.ai"),
            (
                "tavus",
                "Tavus documents its API on docs.tavus.io; keys go to tavusapi.com",
            ),
            (
                "bria",
                "Bria documents its API on docs.bria.ai; keys go to engine.prod.bria-api.com",
            ),
            (
                "beatoven",
                "Beatoven.ai publishes its API specification on GitHub; keys go to public-api.beatoven.ai",
            ),
        ];
        let mut unchecked_exemptions = std::collections::BTreeSet::new();
        for &(key, reason) in EXEMPTIONS {
            assert!(
                !reason.is_empty(),
                "{key} needs an offering-domain exemption reason"
            );
            assert!(
                unchecked_exemptions.insert(key),
                "duplicate offering-domain exemption: {key}"
            );
        }

        let providers = crate::fusiform_providers::fusiform_providers();
        for row in API_KEY_PROVIDERS {
            let Some(id) = row.fusiform_provider_id else {
                continue;
            };
            let Some(provider) = providers.iter().find(|provider| provider.id == id) else {
                panic!("{} names an unknown Fusiform provider: {id}", row.key);
            };
            let Ok(doc) = url::Url::parse(&provider.doc) else {
                panic!("{id} has an invalid documentation URL: {}", provider.doc);
            };
            let Some(doc_host) = doc.domain() else {
                panic!("{id} has no documentation domain: {}", provider.doc);
            };
            if unchecked_exemptions.remove(row.key) {
                continue;
            }
            assert!(
                row.hosts.iter().any(|host| provider_domain(host) == provider_domain(doc_host)),
                "{} maps to {id} with documentation host {doc_host}, outside its receiving host domains: {:?}",
                row.key,
                row.hosts
            );
        }
        assert!(
            unchecked_exemptions.is_empty(),
            "offering-domain exemptions must name mapped catalog rows: {unchecked_exemptions:?}"
        );
    }

    fn published_fusiform_ids() -> std::collections::BTreeSet<&'static str> {
        crate::fusiform_providers::fusiform_providers()
            .iter()
            .map(|provider| provider.id.as_str())
            .collect()
    }

    fn fusiform_skip_errors(
        rows: &[ApiKeyProvider],
        skips: &[(&str, &str)],
        document: &str,
    ) -> Vec<String> {
        let published = published_fusiform_ids();
        let mut errors = Vec::new();
        let mut expected = std::collections::BTreeMap::new();
        for row in rows {
            if let Some(id) = row.fusiform_provider_id {
                if !published.contains(id) {
                    errors.push(format!("unknown row Fusiform id: {id}"));
                }
            }
        }
        for &(id, reason) in skips {
            if !published.contains(id) {
                errors.push(format!("unknown skip Fusiform id: {id}"));
            }
            if rows.iter().any(|row| row.fusiform_provider_id == Some(id)) {
                errors.push(format!("Fusiform id is both skipped and carried: {id}"));
            }
            if !FUSIFORM_SKIP_REASONS.contains(&reason) {
                errors.push(format!("unapproved skip reason for {id}: {reason}"));
            }
            if expected.insert(id, reason).is_some() {
                errors.push(format!("duplicate Fusiform skip: {id}"));
            }
        }

        let mut lines = document
            .lines()
            .skip_while(|line| line.trim() != "| Fusiform id | reason |");
        if lines.next().is_none() {
            errors.push("missing Fusiform skip table".to_owned());
            return errors;
        }
        if lines.next().map(str::trim) != Some("| --- | --- |") {
            errors.push("malformed Fusiform skip table header".to_owned());
        }
        let mut documented = std::collections::BTreeMap::new();
        for line in lines.take_while(|line| line.starts_with('|')) {
            let columns: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
            if columns.len() != 2 {
                errors.push(format!("malformed Fusiform skip line: {line}"));
            } else if documented.insert(columns[0], columns[1]).is_some() {
                errors.push(format!(
                    "duplicate documented Fusiform skip: {}",
                    columns[0]
                ));
            }
        }
        if documented != expected {
            errors.push("Fusiform skip table differs from documented skips".to_owned());
        }
        errors
    }

    #[test]
    fn fusiform_skips_are_published_uncarried_and_documented() {
        assert_eq!(
            fusiform_skip_errors(
                API_KEY_PROVIDERS,
                FUSIFORM_PROVIDER_SKIPS,
                include_str!("../../../../docs/provider-key-evidence.md"),
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn fusiform_skip_gate_rejects_unknown_ids_overlap_and_unapproved_reasons() {
        for (id, reason, expected) in [
            (
                "not-published",
                "OAuth only",
                "unknown skip Fusiform id: not-published",
            ),
            (
                "anthropic",
                "not researched",
                "unapproved skip reason for anthropic: not researched",
            ),
        ] {
            let document =
                format!("| Fusiform id | reason |\n| --- | --- |\n| {id} | {reason} |\n");
            assert_eq!(
                fusiform_skip_errors(&[], &[(id, reason)], &document),
                [expected]
            );
        }
        let mut row = API_KEY_PROVIDERS[0];
        row.fusiform_provider_id = Some("anthropic");
        let document = "| Fusiform id | reason |\n| --- | --- |\n| anthropic | OAuth only |\n";
        assert_eq!(
            fusiform_skip_errors(
                std::slice::from_ref(&row),
                &[("anthropic", "OAuth only")],
                document
            ),
            ["Fusiform id is both skipped and carried: anthropic"]
        );
        row.fusiform_provider_id = Some("not-published");
        assert_eq!(
            fusiform_skip_errors(&[row], &[], "| Fusiform id | reason |\n| --- | --- |\n"),
            ["unknown row Fusiform id: not-published"]
        );
    }

    #[test]
    fn fusiform_skip_gate_checks_document_ids_reasons_and_duplicates() {
        let skips = &[("anthropic", "OAuth only")];
        let header = "| Fusiform id | reason |\n| --- | --- |\n";
        let entry = "| anthropic | OAuth only |\n";
        assert!(fusiform_skip_errors(&[], skips, &format!("{header}{entry}")).is_empty());
        for document in [
            header.to_owned(),
            format!("{header}| openai | OAuth only |\n"),
            format!("{header}| anthropic | no API key in its documentation |\n"),
            format!("{header}{entry}| openai | OAuth only |\n"),
        ] {
            assert_eq!(
                fusiform_skip_errors(&[], skips, &document),
                ["Fusiform skip table differs from documented skips"]
            );
        }
        assert_eq!(
            fusiform_skip_errors(&[], skips, &format!("{header}{entry}{entry}")),
            ["duplicate documented Fusiform skip: anthropic"]
        );
        assert_eq!(
            fusiform_skip_errors(&[], &[skips[0], skips[0]], &format!("{header}{entry}")),
            ["duplicate Fusiform skip: anthropic"]
        );
        assert_eq!(
            fusiform_skip_errors(&[], &[], ""),
            ["missing Fusiform skip table"]
        );
    }

    fn fusiform_vendor_mapping_errors(mapping: &[(ModelVendor, &str)]) -> Vec<String> {
        let published = published_fusiform_ids();
        let mut seen = std::collections::BTreeSet::new();
        let mut errors = Vec::new();
        for &(vendor, id) in mapping {
            if !seen.insert(vendor) {
                errors.push(format!(
                    "duplicate Fusiform mapping for {}",
                    vendor.as_str()
                ));
            }
            if !published.contains(id) {
                errors.push(format!("unknown vendor Fusiform id: {id}"));
            }
        }
        for vendor in ModelVendor::ALL {
            if !seen.contains(vendor) {
                errors.push(format!("unmapped ModelVendor: {}", vendor.as_str()));
            }
        }
        errors
    }

    #[test]
    fn fusiform_vendor_mapping_covers_every_vendor_with_a_published_id() {
        assert_eq!(
            fusiform_vendor_mapping_errors(MODEL_VENDOR_FUSIFORM_IDS),
            Vec::<String>::new()
        );
    }

    #[test]
    fn fusiform_vendor_mapping_gate_rejects_missing_unknown_and_duplicate_entries() {
        let mut mapping = MODEL_VENDOR_FUSIFORM_IDS.to_vec();
        mapping.remove(0);
        assert_eq!(
            fusiform_vendor_mapping_errors(&mapping),
            ["unmapped ModelVendor: anthropic"]
        );
        mapping.insert(0, (Anthropic, "not-published"));
        assert_eq!(
            fusiform_vendor_mapping_errors(&mapping),
            ["unknown vendor Fusiform id: not-published"]
        );
        mapping[0].1 = "anthropic";
        mapping.push(mapping[0]);
        assert_eq!(
            fusiform_vendor_mapping_errors(&mapping),
            ["duplicate Fusiform mapping for anthropic"]
        );
    }

    fn fusiform_routing_resolutions(
        api_rows: &[ApiKeyProvider],
        login_rows: &[LoginProvider],
        mapping: &[(ModelVendor, &str)],
    ) -> Result<std::collections::BTreeMap<String, String>, Vec<String>> {
        let published = published_fusiform_ids();
        let mut vendors_by_id: std::collections::BTreeMap<_, std::collections::BTreeSet<_>> =
            std::collections::BTreeMap::new();
        for (ids, vendors) in api_rows
            .iter()
            // Media-only services without a Fusiform id have local routes, not model aliases.
            // There is no Fusiform entry to resolve those routes against.
            .filter(|row| row.categories != MEDIA || row.fusiform_provider_id.is_some())
            .map(|row| (row.default_provider_ids, row.serves))
            .chain(
                login_rows
                    .iter()
                    // Connector ids route to hosted services, not to Fusiform models.
                    .filter(|row| {
                        !matches!(
                            row.exchange,
                            ExchangeWire::HostedMcp(_) | ExchangeWire::GenericMcp
                        )
                    })
                    .map(|row| (row.default_provider_ids, row.serves)),
            )
        {
            for &id in ids {
                vendors_by_id.entry(id).or_default().extend(vendors);
            }
        }
        let mut resolutions = std::collections::BTreeMap::new();
        let mut errors = Vec::new();
        for (id, vendors) in vendors_by_id {
            // A published provider id resolves directly, even on a multi-vendor row.
            if published.contains(id) {
                continue;
            }
            let mut targets = std::collections::BTreeSet::new();
            for vendor in vendors {
                if let Some((_, target)) = mapping.iter().find(|(value, _)| *value == vendor) {
                    targets.insert(*target);
                } else {
                    errors.push(format!(
                        "{id} serves unmapped ModelVendor: {}",
                        vendor.as_str()
                    ));
                }
            }
            if targets.len() != 1 {
                errors.push(format!(
                    "{id} must resolve to exactly one Fusiform id, got {targets:?}"
                ));
            } else {
                resolutions.insert(id.to_owned(), targets.first().unwrap().to_string());
            }
        }
        if errors.is_empty() {
            Ok(resolutions)
        } else {
            Err(errors)
        }
    }

    #[test]
    fn fusiform_routing_gate_resolves_both_catalogs_and_pins_every_alias() {
        let actual = fusiform_routing_resolutions(
            API_KEY_PROVIDERS,
            LOGIN_PROVIDERS,
            MODEL_VENDOR_FUSIFORM_IDS,
        )
        .unwrap_or_else(|errors| panic!("unresolvable catalog routing ids: {errors:?}"));
        let expected: std::collections::BTreeMap<String, String> =
            serde_json::from_str(include_str!(
                "../../../credentials-core/tests/fixtures/fusiform/routing-resolution.json"
            ))
            .unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn fusiform_routing_gate_uses_all_serves_across_both_catalogs() {
        let mut api = API_KEY_PROVIDERS[0];
        api.default_provider_ids = &["test-alias"];
        api.serves = &[Anthropic];
        let mut login = LOGIN_PROVIDERS[0];
        login.default_provider_ids = &["test-alias"];
        login.serves = &[OpenAI];
        assert_eq!(
            fusiform_routing_resolutions(&[api], &[login], MODEL_VENDOR_FUSIFORM_IDS),
            Err(vec!["test-alias must resolve to exactly one Fusiform id, got {\"anthropic\", \"openai\"}".to_owned()])
        );
        assert_eq!(
            fusiform_routing_resolutions(&[], &[login], MODEL_VENDOR_FUSIFORM_IDS).unwrap(),
            [("test-alias".to_owned(), "openai".to_owned())].into()
        );
        // Distinct model vendors are allowed when their mapped provider identity is the same.
        assert_eq!(
            fusiform_routing_resolutions(
                &[api],
                &[login],
                &[(Anthropic, "anthropic"), (OpenAI, "anthropic")],
            )
            .unwrap(),
            [("test-alias".to_owned(), "anthropic".to_owned())].into()
        );
    }

    #[test]
    fn fusiform_routing_gate_exempts_only_unmapped_media_routes() {
        let mut row = API_KEY_PROVIDERS[0];
        row.default_provider_ids = &["local-route"];
        row.serves = &[];
        row.categories = MEDIA;
        row.fusiform_provider_id = None;
        let resolve = |row| fusiform_routing_resolutions(&[row], &[], MODEL_VENDOR_FUSIFORM_IDS);
        assert_eq!(resolve(row), Ok(Default::default()));

        let unresolved = Err(vec![
            "local-route must resolve to exactly one Fusiform id, got {}".to_owned(),
        ]);
        row.categories = LLM;
        assert_eq!(resolve(row), unresolved);

        row.categories = MEDIA;
        row.fusiform_provider_id = Some("elevenlabs");
        assert_eq!(resolve(row), unresolved);
    }

    #[test]
    fn fusiform_routing_gate_rejects_empty_or_unmapped_serves_but_accepts_direct_ids() {
        let mut row = API_KEY_PROVIDERS[0];
        row.default_provider_ids = &["test-alias"];
        row.serves = &[];
        assert_eq!(
            fusiform_routing_resolutions(
                std::slice::from_ref(&row),
                &[],
                MODEL_VENDOR_FUSIFORM_IDS
            ),
            Err(vec![
                "test-alias must resolve to exactly one Fusiform id, got {}".to_owned()
            ])
        );
        row.serves = &[Anthropic, OpenAI];
        assert_eq!(
            fusiform_routing_resolutions(std::slice::from_ref(&row), &[], &[(OpenAI, "openai")]),
            Err(vec![
                "test-alias serves unmapped ModelVendor: anthropic".to_owned()
            ])
        );
        row.default_provider_ids = &["openai"];
        assert!(fusiform_routing_resolutions(&[row], &[], &[])
            .unwrap()
            .is_empty());
    }

    const NO_DESCRIPTORS: &[(&str, &str)] = &[
        (
            "kagi",
            "Kagi's API portal documents Authorization: Bot <key>, not Bearer or a raw key",
        ),
        (
            "searxng",
            "SearXNG is self-hosted, with instance-specific authentication and hosts",
        ),
        (
            "pagerduty",
            "PagerDuty requires Authorization: Token token=<key>, which the schemes do not express",
        ),
    ];

    fn canonical_host(host: &str) -> bool {
        !host.is_empty()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                    && label.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
    }

    fn canonical_header(header: &str) -> bool {
        !header.is_empty()
            && header.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
            })
    }

    fn check_url(validation: &KeyValidation) -> Option<&str> {
        match validation {
            KeyValidation::OpenAiChat { base_url, .. }
            | KeyValidation::AnthropicMessages { base_url, .. } => Some(base_url),
            KeyValidation::AwsApiKeyGet { url }
            | KeyValidation::FirecrawlCreditUsage { url }
            | KeyValidation::TinyFishWallet { url }
            | KeyValidation::GithubUser { url }
            | KeyValidation::GetEndpoint { url, .. }
            | KeyValidation::PostForInvalidKey { url, .. } => Some(url),
            KeyValidation::CloudflareWorkersAiModels { api_base } => Some(api_base),
            KeyValidation::Unvalidated { .. } => None,
        }
    }

    fn row_model_errors(row: &ApiKeyProvider) -> Vec<&'static str> {
        let mut errors = Vec::new();
        let exempt = NO_DESCRIPTORS.iter().any(|(key, _)| *key == row.key);
        if row.hosts.is_empty() && !exempt {
            errors.push("empty hosts");
        }
        if !row.hosts.iter().all(|host| canonical_host(host)) {
            errors.push("non-canonical host");
        }
        if !row.hosts.windows(2).all(|pair| pair[0] < pair[1]) {
            errors.push("unsorted or duplicate hosts");
        }
        match row.auth {
            Some(auth) if !canonical_header(auth.header) => errors.push("non-canonical header"),
            None if !exempt => errors.push("missing auth"),
            _ => {}
        }
        if row.auth.is_none() && !matches!(row.validation, KeyValidation::Unvalidated { .. }) {
            errors.push("checked row without auth");
        }
        if !row.hosts_doc.starts_with("https://")
            || !url::Url::parse(row.hosts_doc)
                .is_ok_and(|url| url.scheme() == "https" && url.host_str().is_some())
        {
            errors.push("non-https documentation");
        }
        if let Some(url) = check_url(&row.validation) {
            if !url::Url::parse(url)
                .is_ok_and(|url| url.host_str().is_some_and(|host| row.hosts.contains(&host)))
            {
                errors.push("check host outside hosts");
            }
        }
        errors
    }

    #[test]
    fn api_key_row_hosts_and_auth_are_canonical_and_cover_checks() {
        for row in API_KEY_PROVIDERS {
            assert_eq!(row_model_errors(row), Vec::<&str>::new(), "{}", row.key);
        }
        let no_auth: Vec<_> = API_KEY_PROVIDERS
            .iter()
            .filter(|row| row.auth.is_none())
            .map(|row| row.key)
            .collect();
        assert_eq!(
            no_auth
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            NO_DESCRIPTORS
                .iter()
                .map(|(key, _)| *key)
                .collect::<std::collections::BTreeSet<_>>()
        );
        assert_eq!(no_auth.len(), NO_DESCRIPTORS.len());
        assert!(NO_DESCRIPTORS.iter().all(|(_, reason)| !reason.is_empty()));
    }

    #[test]
    fn api_key_row_host_gate_refuses_each_malformed_shape() {
        let original = api_key_provider("openai").unwrap();
        const BAD_HOSTS: &[&[&str]] = &[
            &[],
            &["API.openai.com"],
            &["api.openai.com:443"],
            &["https://api.openai.com"],
            &["api.openai.com/path"],
            &["*.openai.com"],
            &["api.openai.com."],
            &["api..openai.com"],
            &["other.example"],
            &["z.example", "api.openai.com"],
            &["api.openai.com", "api.openai.com"],
        ];
        for &hosts in BAD_HOSTS {
            let mut row = *original;
            row.hosts = hosts;
            assert!(!row_model_errors(&row).is_empty(), "accepted {hosts:?}");
        }
        for header in [
            "",
            "Authorization",
            "x api key",
            "x-api-key:",
            "x-api-key\n",
        ] {
            let mut row = *original;
            row.auth = Some(AuthDescriptor {
                header,
                scheme: AuthScheme::Raw,
            });
            assert!(row_model_errors(&row).contains(&"non-canonical header"));
        }
        for doc in ["http://docs.example", "not a URL", "https:opaque"] {
            let mut row = *original;
            row.hosts_doc = doc;
            assert!(row_model_errors(&row).contains(&"non-https documentation"));
        }
        let mut row = *original;
        row.auth = None;
        assert!(row_model_errors(&row).contains(&"missing auth"));
        row.validation = KeyValidation::Unvalidated { reason: "test" };
        assert!(row_model_errors(&row).contains(&"missing auth"));
        row = *api_key_provider("kagi").unwrap();
        row.validation = original.validation;
        assert!(row_model_errors(&row).contains(&"checked row without auth"));
    }

    fn valid_json_pointer(pointer: &str) -> bool {
        if !pointer.is_empty() && !pointer.starts_with('/') {
            return false;
        }
        let mut chars = pointer.chars();
        while let Some(c) = chars.next() {
            if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
                return false;
            }
        }
        true
    }

    fn evidence_errors(document: &str, rows: &[ApiKeyProvider]) -> Vec<String> {
        let mut errors = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut lines = document.lines().skip_while(|line| {
            line.trim() != "| row | url | date | status | error_code | code field |"
        });
        if lines.next().is_none() {
            return vec!["missing evidence table".to_string()];
        }
        lines.next();
        for line in lines.take_while(|line| line.starts_with('|')) {
            let columns: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
            if columns.len() != 6 {
                errors.push(format!("bad evidence line: {line}"));
                continue;
            }
            let key = columns[0];
            if !seen.insert(key) {
                errors.push(format!("duplicate evidence: {key}"));
            }
            let Some(row) = rows.iter().find(|row| row.key == key) else {
                errors.push(format!("unknown evidence row: {key}"));
                continue;
            };
            let Some(evidence) = row.invalid_key else {
                errors.push(format!("unexpected evidence: {key}"));
                continue;
            };
            if columns[3].parse::<u16>().ok() != Some(evidence.status)
                || columns[4] != evidence.error_code.unwrap_or("-")
                || columns[5] != evidence.error_code_field.unwrap_or("-")
            {
                errors.push(format!("differing evidence: {key}"));
            }
            if !url::Url::parse(columns[1])
                .is_ok_and(|url| url.host_str().is_some_and(|host| row.hosts.contains(&host)))
            {
                errors.push(format!("evidence host outside hosts: {key}"));
            }
        }
        for row in rows {
            if let Some(evidence) = row.invalid_key {
                if !seen.contains(row.key) {
                    errors.push(format!("missing evidence: {}", row.key));
                }
                if evidence.error_code.is_some() != evidence.error_code_field.is_some()
                    || evidence
                        .error_code_field
                        .is_some_and(|pointer| !valid_json_pointer(pointer))
                {
                    errors.push(format!("invalid code pointer pair: {}", row.key));
                }
            }
        }
        errors
    }

    #[test]
    fn api_key_invalid_key_evidence_matches_recorded_lines() {
        assert_eq!(
            evidence_errors(
                include_str!("../../../../docs/provider-key-evidence.md"),
                API_KEY_PROVIDERS
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn api_key_evidence_gate_refuses_missing_extra_duplicate_and_differing_lines() {
        let header = "| row | url | date | status | error_code | code field |\n| --- | --- | --- | --- | --- | --- |\n";
        let line = "| openai | https://api.openai.com/v1/models | 2026-11-10 | 401 | invalid_api_key | /error/code |\n";
        let mut row = *api_key_provider("openai").unwrap();
        row.invalid_key = Some(InvalidKeyEvidence {
            status: 401,
            error_code: Some("invalid_api_key"),
            error_code_field: Some("/error/code"),
        });
        let document = format!("{header}{line}");
        assert!(evidence_errors(&document, std::slice::from_ref(&row)).is_empty());
        for bad in [
            header.to_string(),
            format!("{document}{line}"),
            document.replace("401", "403"),
            document.replace("invalid_api_key", "other"),
            document.replace("/error/code", "/code"),
            document.replace("api.openai.com", "other.example"),
        ] {
            assert!(
                !evidence_errors(&bad, std::slice::from_ref(&row)).is_empty(),
                "accepted {bad}"
            );
        }
        for pair in [
            (None, Some("/error/code")),
            (Some("invalid_api_key"), None),
            (Some("invalid_api_key"), Some("/error/~2code")),
        ] {
            row.invalid_key.as_mut().unwrap().error_code = pair.0;
            row.invalid_key.as_mut().unwrap().error_code_field = pair.1;
            let matching_line = format!(
                "{header}| openai | https://api.openai.com/v1/models | 2026-11-10 | 401 | {} | {} |\n",
                pair.0.unwrap_or("-"), pair.1.unwrap_or("-")
            );
            assert!(evidence_errors(&matching_line, std::slice::from_ref(&row))
                .contains(&"invalid code pointer pair: openai".to_string()));
        }
        row.invalid_key = None;
        assert!(!evidence_errors(&document, &[row]).is_empty());
        assert!(valid_json_pointer("/a~0b/c~1d"));
        assert!(valid_json_pointer(""));
        assert!(!valid_json_pointer("error/code"));
    }
    use std::collections::{BTreeSet, HashSet};

    use super::*;

    #[test]
    fn catalog_entry_expectations_are_separate_from_no_match_expectations() {
        let entry_rows = [
            ("apikey:zai", vec!["llm-provider", "web-search"]),
            ("apikey:openrouter", vec!["llm-provider"]),
            ("oauth:anthropic", vec!["llm-provider", "anthropic-native"]),
            (
                "oauth:anthropic:fourth",
                vec!["llm-provider", "anthropic-native"],
            ),
            ("chatgpt:openai", vec!["llm-provider", "openai-native"]),
            (
                "oauth:snowflake",
                vec!["data-warehouse", "snowflake-native"],
            ),
            (
                "oauth:digitalocean",
                vec!["cloud-infrastructure", "digitalocean-native"],
            ),
            (
                "copilot:github",
                vec!["llm-provider", "github-copilot-native"],
            ),
            ("oauth:cursor", vec!["llm-provider", "cursor-native"]),
            ("oauth:devin", vec!["devin-native"]),
        ];
        for (id, expected) in &entry_rows {
            assert!(
                catalog_match(id).is_some(),
                "entry row became a no-match row: {id}"
            );
            assert_eq!(category_defaults(id), *expected, "entry row {id}");
        }
        let non_empty: BTreeSet<Vec<String>> = entry_rows
            .iter()
            .map(|(id, _)| category_defaults(id))
            .filter(|categories| !categories.is_empty())
            .collect();
        assert!(
            non_empty.len() >= 2,
            "entry rows need distinct non-empty lists"
        );
        assert!(
            entry_rows
                .iter()
                .any(|(id, _)| !category_defaults(id).is_empty()
                    && category_defaults(id) != ["llm-provider"]),
            "an entry row, not a no-match row, must carry a non-llm category"
        );

        // Cookie defaults are a family rule, independent of either provider catalog.
        for id in [
            "cookie:example.com:me",
            "cookie:x",
            "cookie:oauth:anthropic",
        ] {
            assert_eq!(
                category_defaults(id),
                ["browser-session"],
                "cookie row {id}"
            );
        }
        for id in ["apikey:zai-work", "apikey:apns-alfonso", "apple:notes"] {
            assert!(
                catalog_match(id).is_none(),
                "no-match row counted as an entry: {id}"
            );
            assert!(category_defaults(id).is_empty());
        }
    }

    #[test]
    fn kiro_api_key_catalog_entry_is_llm_provider() {
        let row = api_key_provider("kiro").expect("Kiro api-key row");
        assert_eq!(row.default_id, "apikey:kiro");
        assert_eq!(row.display_name, "Kiro");
        assert_eq!(row.dashboard_url, "https://app.kiro.dev");
        assert_eq!(row.placeholder, "ksk_...");
        assert_eq!(category_defaults("apikey:kiro"), ["llm-provider"]);
        assert_eq!(category_defaults("apikey:kiro:work"), ["llm-provider"]);
        assert_eq!(row.serves, &[Anthropic, DeepSeek, Qwen, Zhipu, MiniMax]);
        assert_eq!(
            row.validation,
            KeyValidation::AwsApiKeyGet {
                url: "https://q.us-east-1.amazonaws.com/ListAvailableModels?origin=AI_EDITOR",
            }
        );
    }

    /// `--provider inception` must find this row, stamp new keys `llm-provider` and
    /// nothing else, and probe with a chat completion. The model listing cannot be the
    /// probe: it answers 200 even without a key, so every key would pass.
    #[test]
    fn inception_api_key_catalog_entry_is_llm_provider_and_probed_by_chat() {
        let row = api_key_provider("inception").expect("Inception api-key row");
        assert_eq!(row.default_id, "apikey:inception");
        assert_eq!(
            row.dashboard_url,
            "https://platform.inceptionlabs.ai/dashboard/api-keys"
        );
        assert_eq!(row.categories, LLM);
        assert_eq!(category_defaults("apikey:inception"), ["llm-provider"]);
        assert_eq!(category_defaults("apikey:inception:work"), ["llm-provider"]);
        assert_eq!(row.serves, &[Inception]);
        assert_eq!(serves_for("apikey:inception"), &[Inception]);
        assert_eq!(
            row.validation,
            KeyValidation::OpenAiChat {
                base_url: "https://api.inceptionlabs.ai/v1",
                model: "mercury-2",
            }
        );
    }

    #[test]
    fn byteplus_api_key_row_uses_documented_bearer_chat_and_records_the_auth_refusal() {
        let row = api_key_provider("byteplus").expect("BytePlus api-key row");
        assert_eq!(row.fusiform_provider_id, Some("byteplus"));
        assert_eq!(row.default_id, "apikey:byteplus");
        assert_eq!(row.default_provider_ids, ["byteplus"]);
        assert_eq!(row.display_name, "BytePlus ModelArk");
        assert_eq!(row.auth, Some(BEARER_AUTH));
        assert_eq!(row.hosts, ["ark.ap-southeast.bytepluses.com"]);
        assert_eq!(
            row.hosts_doc,
            "https://docs.byteplus.com/en/docs/ModelArk/1298459"
        );
        assert_eq!(
            row.dashboard_url,
            "https://ai.byteplus.com/ark/region:ap-southeast-1/apiKey"
        );
        assert_eq!(row.categories, LLM);
        assert_eq!(category_defaults("apikey:byteplus"), ["llm-provider"]);
        assert_eq!(category_defaults("apikey:byteplus:work"), ["llm-provider"]);
        assert!(row.serves.is_empty());
        assert!(row.account_id_prompt.is_none());
        assert_eq!(
            row.invalid_key,
            Some(InvalidKeyEvidence {
                status: 401,
                error_code: Some("AuthenticationError"),
                error_code_field: Some("/error/code"),
            })
        );
        assert_eq!(
            row.validation,
            KeyValidation::OpenAiChat {
                base_url: "https://ark.ap-southeast.bytepluses.com/api/v3",
                model: "seed-2-0-lite-260228",
            }
        );
    }

    /// `--provider cloudflare-workers-ai` must find this row, stamp new tokens
    /// `llm-provider` only, probe the account-scoped model search, and ask for an account
    /// id in Cloudflare's shape. It is the only row that asks for one.
    #[test]
    fn cloudflare_workers_ai_row_is_llm_provider_and_asks_for_a_hex_account_id() {
        let row = api_key_provider("cloudflare-workers-ai").expect("Cloudflare api-key row");
        assert_eq!(row.default_id, "apikey:cloudflare-workers-ai");
        assert_eq!(row.display_name, "Cloudflare Workers AI");
        assert_eq!(
            row.dashboard_url,
            "https://dash.cloudflare.com/profile/api-tokens"
        );
        assert!(row.placeholder.contains("Workers AI"));
        assert!(row.placeholder.contains("not the Global API Key"));
        assert_eq!(row.categories, LLM);
        assert_eq!(
            category_defaults("apikey:cloudflare-workers-ai"),
            ["llm-provider"]
        );
        assert_eq!(
            category_defaults("apikey:cloudflare-workers-ai:work"),
            ["llm-provider"]
        );
        assert_eq!(
            row.validation,
            KeyValidation::CloudflareWorkersAiModels {
                api_base: "https://api.cloudflare.com/client/v4",
            }
        );
        let prompt = row.account_id_prompt.expect("asks for an account id");
        assert_eq!(prompt.format, AccountIdFormat::LowerHex32);
        let with_prompt: Vec<_> = API_KEY_PROVIDERS
            .iter()
            .filter(|entry| entry.account_id_prompt.is_some())
            .map(|entry| entry.key)
            .collect();
        assert_eq!(with_prompt, ["cloudflare-workers-ai"]);
    }

    #[test]
    fn lower_hex_32_accepts_only_a_cloudflare_shaped_account_id() {
        let format = AccountIdFormat::LowerHex32;
        assert!(format.accepts("0123456789abcdef0123456789abcdef"));
        for bad in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdeg",
            " 0123456789abcdef0123456789abcde",
            "0123456789abcdef-123456789abcdef",
        ] {
            assert!(!format.accepts(bad), "accepted {bad:?}");
        }
    }

    #[test]
    fn api_key_routing_ids_match_the_reviewed_table() {
        let expected: &[(&str, &[&str])] = &[
            ("kiro", &[]),
            ("zai", &["zai-coding-plan"]),
            ("openrouter", &["openrouter"]),
            ("deepseek", &["deepseek"]),
            ("cerebras", &["cerebras"]),
            ("fireworks-ai", &["fireworks-ai"]),
            ("groq", &["groq"]),
            ("mistral", &["mistral"]),
            ("together", &["togetherai"]),
            ("perplexity", &["perplexity"]),
            ("moonshot", &["moonshotai"]),
            ("huggingface", &["huggingface"]),
            ("nvidia", &["nvidia"]),
            ("xai", &["xai"]),
            ("openai", &["openai-platform"]),
            ("google", &["google"]),
            ("anthropic", &["anthropic-platform"]),
            ("inception", &["inception"]),
            ("cloudflare-workers-ai", &["cloudflare-workers-ai"]),
            ("abliteration", &["abliteration-ai"]),
            ("aiand", &["aiand"]),
            ("baseten", &["baseten"]),
            ("charm-hyper", &["hyper"]),
            ("cline-pass", &["cline-pass"]),
            ("commandcode", &["commandcode"]),
            ("deepinfra", &["deepinfra"]),
            ("firepass", &[]),
            ("gmi-cloud", &["gmicloud"]),
            ("meta", &["meta"]),
            ("minimax-code", &["minimax-coding-plan"]),
            ("minimax-code-cn", &["minimax-cn-coding-plan"]),
            ("nanogpt", &["nano-gpt"]),
            ("novita", &["novita-ai"]),
            ("ollama-cloud", &["ollama-cloud"]),
            ("opencode-go", &["opencode-go"]),
            ("opencode-zen", &["opencode"]),
            ("qianfan", &[]),
            ("qwen-portal", &[]),
            ("sakana", &["sakana"]),
            ("siliconflow", &["siliconflow"]),
            ("siliconflow-cn", &["siliconflow-cn"]),
            ("singularityapi-dev", &[]),
            ("singularityapi-tech", &[]),
            ("stepfun", &["stepfun-ai"]),
            ("synthetic", &["synthetic"]),
            ("typesafe", &["typesafe"]),
            ("umans", &["umans-ai-coding-plan"]),
            ("venice", &["venice"]),
            ("vercel-ai-gateway", &["vercel"]),
            ("wafer-serverless", &[]),
            ("xiaomi-token-plan-ams", &["xiaomi-token-plan-ams"]),
            ("xiaomi-token-plan-cn", &["xiaomi-token-plan-cn"]),
            ("xiaomi-token-plan-sgp", &["xiaomi-token-plan-sgp"]),
            ("yolo-auto", &[]),
            ("zenmux", &["zenmux"]),
            ("zhipu-coding-plan", &["zhipuai-coding-plan"]),
            ("kimi-for-coding", &["kimi-code-plan-global"]),
            ("tavily", &[]),
            ("kagi", &[]),
            ("exa", &[]),
            ("parallel", &[]),
            ("brave", &[]),
            ("firecrawl", &[]),
            ("jina", &[]),
            ("tinyfish", &[]),
            ("searxng", &[]),
            ("elevenlabs", &["elevenlabs"]),
            ("302ai", &["302ai"]),
            ("abacus", &["abacus"]),
            ("above", &["above"]),
            ("agentrouter", &["agentrouter"]),
            ("agnes", &["agnes"]),
            ("ai-router", &["ai-router"]),
            ("aihubmix", &["aihubmix"]),
            ("aimlapi", &["aimlapi"]),
            ("ainetcafe", &["ainetcafe"]),
            ("aixy", &["aixy"]),
            ("aki-io", &["aki-io"]),
            ("alibaba", &["alibaba"]),
            ("alibaba-cn", &["alibaba-cn"]),
            ("alibaba-coding-plan", &["alibaba-coding-plan"]),
            ("alibaba-coding-plan-cn", &["alibaba-coding-plan-cn"]),
            ("alibaba-token-plan", &["alibaba-token-plan"]),
            ("alibaba-token-plan-cn", &["alibaba-token-plan-cn"]),
            ("ambient", &["ambient"]),
            ("amd", &["amd"]),
            ("anyapi", &["anyapi"]),
            ("arcee", &["arcee"]),
            ("auriko", &["auriko"]),
            ("bailing", &["bailing"]),
            ("bee", &["bee"]),
            ("berget", &["berget"]),
            ("blueclaw", &["blueclaw"]),
            ("bothub", &["bothub"]),
            ("boundless", &["boundless"]),
            ("chutes", &["chutes"]),
            ("claudinio", &["claudinio"]),
            ("cloudferro-sherlock", &["cloudferro-sherlock"]),
            ("cohere", &["cohere"]),
            ("coralbricks", &["coralbricks"]),
            ("cortecs", &["cortecs"]),
            ("crossmodel", &["crossmodel"]),
            ("crusoe", &["crusoe"]),
            ("daoxe", &["daoxe"]),
            ("digitalocean", &["digitalocean"]),
            ("dinference", &["dinference"]),
            ("drun", &["drun"]),
            ("echo", &["echo"]),
            ("edenai", &["edenai"]),
            ("empiriolabs", &["empiriolabs"]),
            ("engy", &["engy"]),
            ("evroc", &["evroc"]),
            ("fastrouter", &["fastrouter"]),
            ("freemodel", &["freemodel"]),
            ("friendli", &["friendli"]),
            ("frogbot", &["frogbot"]),
            ("google-vertex", &["google-vertex"]),
            ("greenpt", &["greenpt"]),
            ("helicone", &["helicone"]),
            ("hopper", &["hopper"]),
            ("hpc-ai", &["hpc-ai"]),
            ("impossibl", &["impossibl"]),
            ("inceptron", &["inceptron"]),
            ("inco", &["inco"]),
            ("infer", &["infer"]),
            ("inference", &["inference"]),
            ("inferx", &["inferx"]),
            ("infomaniak", &["infomaniak"]),
            ("io-net", &["io-net"]),
            ("iteracompute", &["iteracompute"]),
            ("jalapeno", &["jalapeno"]),
            ("jiekou", &["jiekou"]),
            ("kenari", &["kenari"]),
            ("kilo", &["kilo"]),
            ("kimi-code-plan-cn", &["kimi-code-plan-cn"]),
            ("klokintegration", &["klokintegration"]),
            ("kosmik", &["kosmik"]),
            ("liquid", &["liquid"]),
            ("llmgateway", &["llmgateway"]),
            ("llmgateway-providers", &["llmgateway-providers"]),
            ("llmtr", &["llmtr"]),
            ("longcat", &["longcat"]),
            ("lowrouter", &["lowrouter"]),
            ("lucidquery", &["lucidquery"]),
            ("meganova", &["meganova"]),
            ("melious", &["melious"]),
            ("merge-gateway", &["merge-gateway"]),
            ("minimax", &["minimax"]),
            ("minimax-cn", &["minimax-cn"]),
            ("mixlayer", &["mixlayer"]),
            ("moark", &["moark"]),
            ("model-oracle-ai", &["model-oracle-ai"]),
            ("modular", &["modular"]),
            ("moonshotai-cn", &["moonshotai-cn"]),
            ("morph", &["morph"]),
            ("munito", &["munito"]),
            ("munito-eu", &["munito-eu"]),
            ("nan", &["nan"]),
            ("nearai", &["nearai"]),
            ("nebius", &["nebius"]),
            ("neuralwatt", &["neuralwatt"]),
            ("ofox", &["ofox"]),
            ("opper", &["opper"]),
            ("orcarouter", &["orcarouter"]),
            ("ovhcloud", &["ovhcloud"]),
            ("pareto", &["pareto"]),
            ("pendra", &["pendra"]),
            ("perplexity-agent", &["perplexity-agent"]),
            ("pioneer", &["pioneer"]),
            ("poe", &["poe"]),
            ("prime", &["prime"]),
            ("privatemode-ai", &["privatemode-ai"]),
            ("qiniu-ai", &["qiniu-ai"]),
            ("reflection", &["reflection"]),
            ("requesty", &["requesty"]),
            ("runinfra", &["runinfra"]),
            ("salad-cloud", &["salad-cloud"]),
            ("sambanova", &["sambanova"]),
            ("sarvam", &["sarvam"]),
            ("standardcompute", &["standardcompute"]),
            ("stepfun-cn", &["stepfun"]),
            ("stepfun-ai-step-plan", &["stepfun-ai-step-plan"]),
            ("stepfun-step-plan", &["stepfun-step-plan"]),
            ("subconscious", &["subconscious"]),
            ("submodel", &["submodel"]),
            ("tempr", &["tempr"]),
            ("tensorx", &["tensorx"]),
            ("the-grid-ai", &["the-grid-ai"]),
            ("thinkingmachines", &["thinkingmachines"]),
            ("tinfoil", &["tinfoil"]),
            ("tokengo", &["tokengo"]),
            ("trustedrouter", &["trustedrouter"]),
            ("unorouter", &["unorouter"]),
            ("upstage", &["upstage"]),
            ("vivgrid", &["vivgrid"]),
            ("volcengine", &["volcengine"]),
            ("voyage", &[]),
            ("vultr", &["vultr"]),
            ("wallaby", &["wallaby"]),
            ("wally", &["wally"]),
            ("wandb", &["wandb"]),
            ("xiaomi", &["xiaomi"]),
            ("xpersona", &["xpersona"]),
            ("zai-api", &["zai"]),
            ("zeldoc", &["zeldoc"]),
            ("zenifra", &["zenifra"]),
            ("zhipuai", &["zhipuai"]),
            ("modelis", &["modelis"]),
            ("modelscope", &["modelscope"]),
            ("poolside", &["poolside"]),
            ("regolo-ai", &["regolo-ai"]),
            ("scaleway", &["scaleway"]),
            ("sensenova", &["sensenova"]),
            ("stackit", &["stackit"]),
            ("vancine", &["vancine"]),
            ("volcengine-coding-plan", &["volcengine-coding-plan"]),
            ("byteplus", &["byteplus"]),
            ("abliteratedllm", &["abliteratedllm"]),
            ("adaption", &["adaption"]),
            ("adzuki", &["adzuki"]),
            ("aigrow", &["aigrow"]),
            ("aipg", &["aipg"]),
            ("aistupidlevel", &["aistupidlevel"]),
            ("anonrouter", &["anonrouter"]),
            ("apiko", &["apiko"]),
            ("augure", &["augure"]),
            ("autarcho", &["autarcho"]),
            ("bumo", &["bumo"]),
            ("cheapaimodel", &["cheapaimodel"]),
            ("cheapest-token", &["cheapest-token"]),
            ("cheapllm", &["cheapllm"]),
            ("cloudcode", &["cloudcode"]),
            ("concentrate", &["concentrate"]),
            ("confidential-ai", &["confidential-ai"]),
            ("dothoosh", &["dothoosh"]),
            ("doubleword", &["doubleword"]),
            ("entrim", &["entrim"]),
            ("ezkielyna", &["ezkielyna"]),
            ("fiftyx", &["fiftyx"]),
            ("fortytwo", &["fortytwo"]),
            ("frequency", &["frequency"]),
            ("gisoo", &["gisoo"]),
            ("graphn", &["graphn"]),
            ("hostinger-router", &["hostinger-router"]),
            ("hubris", &["hubris"]),
            ("inferall", &["inferall"]),
            ("inference-coop", &["inference-coop"]),
            ("inferenceapis", &["inferenceapis"]),
            ("inferris", &["inferris"]),
            ("infersia", &["infersia"]),
            ("isoquant", &["isoquant"]),
            ("joingonka", &["joingonka"]),
            ("jzstoken", &["jzstoken"]),
            ("keln", &["keln"]),
            ("kitani", &["kitani"]),
            ("klavo", &["klavo"]),
            ("korouter", &["korouter"]),
            ("kunavo", &["kunavo"]),
            ("lithosai", &["lithosai"]),
            ("logits", &["logits"]),
            ("lyceum", &["lyceum"]),
            ("mallard", &["mallard"]),
            ("moneo", &["moneo"]),
            ("nokeep", &["nokeep"]),
            ("oathbreaker", &["oathbreaker"]),
            ("obscurify", &["obscurify"]),
            ("outerlabs", &["outerlabs"]),
            ("paraloncloud", &["paraloncloud"]),
            ("phala", &["phala"]),
            ("phase", &["phase"]),
            ("powerspring", &["powerspring"]),
            ("primalabs", &["primalabs"]),
            ("proxystacks", &["proxystacks"]),
            ("refuseless", &["refuseless"]),
            ("ruapi", &["ruapi"]),
            ("runcrate", &["runcrate"]),
            ("sagg", &["sagg"]),
            ("sandbase", &["sandbase"]),
            ("sokkan", &["sokkan"]),
            ("sparrowcodes", &["sparrowcodes"]),
            ("steadyrouter", &["steadyrouter"]),
            ("stepping-stone", &["stepping-stone"]),
            ("superbot-gg", &["superbot-gg"]),
            ("synthorai", &["synthorai"]),
            ("teamorouter", &["teamorouter"]),
            ("therouter", &["therouter"]),
            ("toapis", &["toapis"]),
            ("tokenify", &["tokenify"]),
            ("tokenlab", &["tokenlab"]),
            ("tokenwatt", &["tokenwatt"]),
            ("trustedtokens", &["trustedtokens"]),
            ("turion", &["turion"]),
            ("uncensuredai", &["uncensuredai"]),
            ("unrestricted", &["unrestricted"]),
            ("uplinkswitch", &["uplinkswitch"]),
            ("verda", &["verda"]),
            ("watt", &["watt"]),
            ("xxapi", &["xxapi"]),
            ("zerogpu", &["zerogpu"]),
            ("zro", &["zro"]),
            ("decisionmodels", &["decisionmodels"]),
            ("huawei-maas", &["huawei-maas"]),
            ("meragpt", &["meragpt"]),
            ("nodecode", &["nodecode"]),
            ("rayline", &["rayline"]),
            ("amd-tokenlab", &["amd-tokenlab"]),
            ("gnani", &["gnani"]),
            ("kimchi", &["kimchi"]),
            ("saygm", &["saygm"]),
            ("subq", &["subq"]),
            ("tokenharbor", &["tokenharbor"]),
            ("respan", &["respan"]),
            ("klingai", &[]),
            ("fal", &["fal"]),
            ("replicate", &["replicate"]),
            ("bfl", &["bfl"]),
            ("stability", &["stability"]),
            ("recraft", &["recraft"]),
            ("leonardo", &["leonardo"]),
            ("krea", &["krea"]),
            ("freepik", &["freepik"]),
            ("photoroom", &["photoroom"]),
            ("runway", &["runway"]),
            ("luma", &["luma"]),
            ("pika", &["pika"]),
            ("hedra", &["hedra"]),
            ("heygen", &["heygen"]),
            ("d-id", &["d-id"]),
            ("synthesia", &["synthesia"]),
            ("tavus", &["tavus"]),
            ("pixverse", &["pixverse"]),
            ("vidu", &["vidu"]),
            ("higgsfield", &["higgsfield"]),
            ("ltx", &["ltx"]),
            ("sync", &["sync"]),
            ("wavespeed", &["wavespeed"]),
            ("segmind", &["segmind"]),
            ("runware", &["runware"]),
            ("cartesia", &["cartesia"]),
            ("deepgram", &["deepgram"]),
            ("assemblyai", &["assemblyai"]),
            ("speechmatics", &["speechmatics"]),
            ("revai", &["revai"]),
            ("gladia", &["gladia"]),
            ("soniox", &["soniox"]),
            ("resemble", &["resemble"]),
            ("fish-audio", &["fish-audio"]),
            ("murf", &["murf"]),
            ("inworld", &["inworld"]),
            ("rime", &["rime"]),
            ("speechify", &["speechify"]),
            ("topaz", &["topaz"]),
            ("removebg", &["removebg"]),
            ("bria", &["bria"]),
            ("mureka", &["mureka"]),
            ("beatoven", &["beatoven"]),
            ("soundverse", &["soundverse"]),
            ("soundraw", &["soundraw"]),
            ("loudly", &["loudly"]),
            ("ideogram", &["ideogram"]),
            ("wellsaid", &["wellsaid"]),
            ("pagerduty", &[]),
            ("github", &[]),
        ];
        assert_eq!(
            API_KEY_PROVIDERS
                .iter()
                .map(|row| row.key)
                .collect::<Vec<_>>(),
            expected.iter().map(|(key, _)| *key).collect::<Vec<_>>()
        );
        for (key, ids) in expected {
            for id in [format!("apikey:{key}"), format!("apikey:{key}:work")] {
                assert_eq!(default_provider_ids(&id), *ids, "{id}");
                assert_eq!(provider(&id), Some(*key));
                // Media consumers receive only the rows assigned to their group.
                assert_eq!(
                    category_defaults(&id)
                        .iter()
                        .any(|category| category == "media-provider"),
                    matches!(*key, "openai" | "google")
                        || MEDIA_ONLY_KEYS.contains(key)
                        || FUSIFORM_LLM_AND_MEDIA_KEYS.contains(key),
                    "{id}"
                );
            }
        }
        assert_eq!(provider("apikey:unknown"), None);
        assert_eq!(provider("chatgpt:openai:work"), Some("openai"));
        assert_eq!(provider("copilot:github"), Some("github-copilot"));
        assert!(matches!(
            api_key_provider("minimax-code-cn").unwrap().validation,
            KeyValidation::OpenAiChat {
                base_url: "https://api.minimax.cn/v1",
                ..
            }
        ));
    }

    #[test]
    fn both_catalogs_have_exact_owner_supplied_assignments() {
        // 15 original API-key rows, 37 model providers mirrored from oh-my-pi,
        // Kiro, Anthropic, Inception, Cloudflare Workers AI, Kimi coding,
        // 9 search APIs, ElevenLabs, fal.ai and Replicate for media, Voyage for embeddings,
        // 46 additional media and speech APIs,
        // 245 more rows from the Fusiform provider list (see docs/provider-key-evidence.md),
        // and the PagerDuty and GitHub connectors.
        assert_eq!(API_KEY_PROVIDERS.len(), 363);
        assert_eq!(LOGIN_PROVIDERS.len(), 23);
        // The category tests below pin the model, search, media and embedding rows
        // and require every row to be listed.
        let login_categories: Vec<_> = LOGIN_PROVIDERS
            .iter()
            .map(|entry| {
                (
                    entry.default_id,
                    entry
                        .categories
                        .iter()
                        .map(|c| c.as_str())
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            login_categories,
            vec![
                ("oauth:anthropic", vec!["llm-provider"]),
                ("chatgpt:openai", vec!["llm-provider"]),
                ("oauth:xai", vec!["llm-provider"]),
                ("copilot:github", vec!["llm-provider"]),
                ("oauth:kimi", vec!["llm-provider"]),
                ("oauth:meta", vec!["llm-provider"]),
                ("oauth:google", vec!["llm-provider"]),
                ("oauth:google-workspace", vec!["connector"]),
                ("oauth:slack", vec!["connector"]),
                ("antigravity:google", vec!["llm-provider"]),
                ("oauth:cursor", vec!["llm-provider"]),
                ("oauth:devin", vec![]),
                ("oauth:snowflake", vec!["data-warehouse"]),
                ("oauth:digitalocean", vec!["cloud-infrastructure"]),
                ("oauth:notion", vec!["connector"]),
                ("oauth:linear", vec!["connector"]),
                ("oauth:atlassian", vec!["connector"]),
                ("oauth:canva", vec!["connector"]),
                ("oauth:stripe", vec!["connector"]),
                ("oauth:vercel", vec!["connector"]),
                ("oauth:figma", vec!["connector"]),
                ("oauth:supabase", vec!["connector"]),
                ("oauth:mcp", vec!["connector"]),
            ]
        );
        assert_eq!(
            CredentialCategory::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>(),
            [
                "llm-provider",
                "llm-gateway",
                "data-warehouse",
                "cloud-infrastructure",
                "web-search",
                "media-provider",
                "embedding-provider",
                "connector",
                "chat-bot",
            ]
        );
        assert_eq!(
            ModelVendor::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>(),
            [
                "anthropic",
                "openai",
                "google",
                "xai",
                "deepseek",
                "mistral",
                "moonshot",
                "zhipu",
                "meta",
                "qwen",
                "perplexity",
                "nvidia",
                "minimax",
                "xiaomi",
                "stepfun",
                "inception"
            ]
        );
    }

    /// The api-key model providers this table held before oh-my-pi's were mirrored.
    const ORIGINAL_LLM_KEYS: &[&str] = &[
        "openrouter",
        "cerebras",
        "fireworks-ai",
        "groq",
        "mistral",
        "together",
        "moonshot",
        "huggingface",
        "nvidia",
        "xai",
        "openai",
        "google",
    ];

    /// Every oh-my-pi `login "api-key"` model provider this table did not already have,
    /// under oh-my-pi's own provider id. Two live credentials already sit at
    /// `apikey:opencode-go` and `apikey:ollama-cloud`, so those spellings are load-bearing.
    const MIRRORED_LLM_KEYS: &[&str] = &[
        "abliteration",
        "aiand",
        "baseten",
        "charm-hyper",
        "cline-pass",
        "commandcode",
        "deepinfra",
        "firepass",
        "gmi-cloud",
        "meta",
        "minimax-code",
        "minimax-code-cn",
        "nanogpt",
        "novita",
        "opencode-go",
        "opencode-zen",
        "qianfan",
        "qwen-portal",
        "sakana",
        "siliconflow",
        "siliconflow-cn",
        "singularityapi-dev",
        "singularityapi-tech",
        "stepfun",
        "typesafe",
        "umans",
        "venice",
        "vercel-ai-gateway",
        "wafer-serverless",
        "xiaomi-token-plan-ams",
        "xiaomi-token-plan-cn",
        "xiaomi-token-plan-sgp",
        "yolo-auto",
        "zenmux",
        "zhipu-coding-plan",
    ];

    /// Search-only APIs. Their keys are not model credentials.
    const SEARCH_KEYS: &[&str] = &[
        "tavily",
        "kagi",
        "exa",
        "parallel",
        "brave",
        "firecrawl",
        "jina",
        "tinyfish",
        "searxng",
    ];

    const MEDIA_ONLY_KEYS: &[&str] = &[
        "assemblyai",
        "beatoven",
        "bfl",
        "bria",
        "cartesia",
        "d-id",
        "deepgram",
        "elevenlabs",
        "fal",
        "fish-audio",
        "freepik",
        "gladia",
        "hedra",
        "heygen",
        "higgsfield",
        "ideogram",
        "inworld",
        "klingai",
        "krea",
        "leonardo",
        "loudly",
        "ltx",
        "luma",
        "mureka",
        "murf",
        "photoroom",
        "pika",
        "pixverse",
        "recraft",
        "removebg",
        "replicate",
        "resemble",
        "revai",
        "rime",
        "runware",
        "runway",
        "segmind",
        "soniox",
        "soundraw",
        "soundverse",
        "speechify",
        "speechmatics",
        "stability",
        "sync",
        "synthesia",
        "tavus",
        "topaz",
        "vidu",
        "wavespeed",
        "wellsaid",
    ];

    /// Model providers added from Fusiform's provider list, each under its Fusiform id.
    const FUSIFORM_LLM_KEYS: &[&str] = &[
        "302ai",
        "abacus",
        "above",
        "agentrouter",
        "agnes",
        "ai-router",
        "aihubmix",
        "aimlapi",
        "ainetcafe",
        "aixy",
        "aki-io",
        "alibaba",
        "alibaba-cn",
        "alibaba-coding-plan",
        "alibaba-coding-plan-cn",
        "alibaba-token-plan",
        "alibaba-token-plan-cn",
        "ambient",
        "amd",
        "amd-tokenlab",
        "anyapi",
        "arcee",
        "auriko",
        "bailing",
        "bee",
        "berget",
        "blueclaw",
        "bothub",
        "boundless",
        "chutes",
        "claudinio",
        "cloudferro-sherlock",
        "cohere",
        "coralbricks",
        "cortecs",
        "crossmodel",
        "crusoe",
        "daoxe",
        "digitalocean",
        "dinference",
        "drun",
        "echo",
        "edenai",
        "empiriolabs",
        "engy",
        "evroc",
        "fastrouter",
        "freemodel",
        "friendli",
        "frogbot",
        "gnani",
        "google-vertex",
        "greenpt",
        "helicone",
        "hopper",
        "hpc-ai",
        "impossibl",
        "inceptron",
        "inco",
        "infer",
        "inference",
        "inferx",
        "infomaniak",
        "io-net",
        "iteracompute",
        "jalapeno",
        "jiekou",
        "kenari",
        "kilo",
        "kimchi",
        "kimi-code-plan-cn",
        "klokintegration",
        "kosmik",
        "liquid",
        "llmgateway",
        "llmgateway-providers",
        "llmtr",
        "longcat",
        "lowrouter",
        "lucidquery",
        "meganova",
        "melious",
        "merge-gateway",
        "minimax",
        "minimax-cn",
        "mixlayer",
        "moark",
        "model-oracle-ai",
        "modular",
        "moonshotai-cn",
        "morph",
        "munito",
        "munito-eu",
        "nan",
        "nearai",
        "nebius",
        "neuralwatt",
        "ofox",
        "opper",
        "orcarouter",
        "ovhcloud",
        "pareto",
        "pendra",
        "perplexity-agent",
        "pioneer",
        "poe",
        "prime",
        "privatemode-ai",
        "qiniu-ai",
        "reflection",
        "requesty",
        "respan",
        "runinfra",
        "salad-cloud",
        "sambanova",
        "sarvam",
        "saygm",
        "standardcompute",
        "stepfun-cn",
        "stepfun-ai-step-plan",
        "stepfun-step-plan",
        "subconscious",
        "submodel",
        "subq",
        "tempr",
        "tensorx",
        "the-grid-ai",
        "thinkingmachines",
        "tinfoil",
        "tokengo",
        "tokenharbor",
        "trustedrouter",
        "unorouter",
        "upstage",
        "vivgrid",
        "volcengine",
        "vultr",
        "wallaby",
        "wally",
        "wandb",
        "xiaomi",
        "xpersona",
        "zai-api",
        "zeldoc",
        "zenifra",
        "zhipuai",
        "modelis",
        "modelscope",
        "poolside",
        "regolo-ai",
        "scaleway",
        "sensenova",
        "stackit",
        "vancine",
        "volcengine-coding-plan",
        "byteplus",
        "abliteratedllm",
        "adaption",
        "adzuki",
        "aigrow",
        "aipg",
        "aistupidlevel",
        "anonrouter",
        "apiko",
        "augure",
        "autarcho",
        "bumo",
        "cheapaimodel",
        "cheapest-token",
        "cheapllm",
        "cloudcode",
        "concentrate",
        "confidential-ai",
        "dothoosh",
        "doubleword",
        "entrim",
        "ezkielyna",
        "fiftyx",
        "fortytwo",
        "frequency",
        "gisoo",
        "graphn",
        "hostinger-router",
        "hubris",
        "inferall",
        "inference-coop",
        "inferenceapis",
        "inferris",
        "infersia",
        "isoquant",
        "joingonka",
        "jzstoken",
        "keln",
        "kitani",
        "klavo",
        "korouter",
        "kunavo",
        "lithosai",
        "logits",
        "lyceum",
        "mallard",
        "moneo",
        "nokeep",
        "oathbreaker",
        "obscurify",
        "outerlabs",
        "paraloncloud",
        "phala",
        "phase",
        "powerspring",
        "primalabs",
        "proxystacks",
        "refuseless",
        "ruapi",
        "runcrate",
        "sagg",
        "sandbase",
        "sokkan",
        "sparrowcodes",
        "steadyrouter",
        "stepping-stone",
        "superbot-gg",
        "synthorai",
        "teamorouter",
        "therouter",
        "toapis",
        "tokenify",
        "tokenlab",
        "tokenwatt",
        "trustedtokens",
        "turion",
        "uncensuredai",
        "unrestricted",
        "uplinkswitch",
        "verda",
        "watt",
        "xxapi",
        "zerogpu",
        "zro",
        "decisionmodels",
        "huawei-maas",
        "meragpt",
        "nodecode",
        "rayline",
    ];

    /// The rows in `FUSIFORM_LLM_KEYS` whose Fusiform entry also lists audio, image or
    /// video output, so they default to `media-provider` as well.
    const FUSIFORM_LLM_AND_MEDIA_KEYS: &[&str] = &[
        "302ai",
        "abacus",
        "aihubmix",
        "aimlapi",
        "alibaba",
        "alibaba-cn",
        "alibaba-token-plan",
        "alibaba-token-plan-cn",
        "digitalocean",
        "edenai",
        "fastrouter",
        "google-vertex",
        "kenari",
        "kilo",
        "merge-gateway",
        "nan",
        "nearai",
        "poe",
        "qiniu-ai",
        "requesty",
        "regolo-ai",
        "stepfun-cn",
        "inference-coop",
        "steadyrouter",
        "zerogpu",
        "saygm",
    ];

    /// Catalogued keys used by both model and web-search consumers.
    const DUAL_USE_KEYS: &[&str] = &[
        "deepseek",
        "ollama-cloud",
        "perplexity",
        "synthetic",
        "zai",
        "kimi-for-coding",
    ];

    /// Providers whose keys cannot be stored as a plain pasted key, so they have no row:
    /// - local servers whose "key" is a localhost placeholder, so there is no secret;
    /// - keys usable only with per-deployment settings a row cannot carry (litellm needs
    ///   the proxy's base URL, coreweave an OpenAI-Project header);
    /// - providers whose login is a custom, OAuth or device-code flow, not a pasted key.
    const LEFT_OUT_KEYS: &[&str] = &[
        "llama.cpp",
        "lm-studio",
        "ollama",
        "vllm",
        "litellm",
        "coreweave",
        "cloudflare-ai-gateway",
        "cursor",
        "devin",
        "github-copilot",
        "gitlab-duo",
        "gitlab-duo-agent",
        "google-antigravity",
        "google-gemini-cli",
        "kimi-code",
        "muse-code",
        "openai-codex",
        "openai-codex-device",
        "stencil",
        "xai-oauth",
        "zai-coding-plan",
    ];

    /// A key created under any model provider must be stamped `llm-provider`, or no LLM
    /// consumer's category grant reaches it until an operator fixes it by hand. Checked
    /// for the bare id and for a labeled account, since both are stamped at creation.
    #[test]
    fn every_model_provider_row_is_stamped_llm_provider() {
        for key in ORIGINAL_LLM_KEYS
            .iter()
            .chain(MIRRORED_LLM_KEYS)
            .chain(FUSIFORM_LLM_KEYS)
            .chain([
                &"kiro",
                &"anthropic",
                &"inception",
                &"cloudflare-workers-ai",
            ])
        {
            let row = api_key_provider(key).unwrap_or_else(|| panic!("no api-key row {key}"));
            assert_eq!(row.default_id, format!("apikey:{key}"));
            for id in [format!("apikey:{key}"), format!("apikey:{key}:work")] {
                let expected = if matches!(*key, "openai" | "google")
                    || FUSIFORM_LLM_AND_MEDIA_KEYS.contains(key)
                {
                    vec!["llm-provider", "media-provider"]
                } else {
                    vec!["llm-provider"]
                };
                assert_eq!(category_defaults(&id), expected, "{id}");
            }
        }
        // Every row must be listed somewhere, so a new row cannot land uncategorised
        // without this test naming it.
        for entry in API_KEY_PROVIDERS {
            assert!(
                ORIGINAL_LLM_KEYS.contains(&entry.key)
                    || MIRRORED_LLM_KEYS.contains(&entry.key)
                    || FUSIFORM_LLM_KEYS.contains(&entry.key)
                    || DUAL_USE_KEYS.contains(&entry.key)
                    || SEARCH_KEYS.contains(&entry.key)
                    || MEDIA_ONLY_KEYS.contains(&entry.key)
                    || entry.key == "voyage"
                    || entry.key == "kiro"
                    || entry.key == "anthropic"
                    || entry.key == "inception"
                    || entry.key == "pagerduty"
                    || entry.key == "github"
                    || entry.key == "cloudflare-workers-ai",
                "api-key row {} is in no category list",
                entry.key
            );
        }
    }

    /// Every LLM consumer is granted `llm-provider`, so search-only keys must not be filed
    /// there. The search-only rows receive `web-search`; dual-use rows receive both categories.
    #[test]
    fn search_keys_are_web_search_and_never_llm_provider() {
        for key in SEARCH_KEYS {
            let row = api_key_provider(key).unwrap_or_else(|| panic!("no api-key row {key}"));
            assert_eq!(row.default_id, format!("apikey:{key}"));
            assert!(row.serves.is_empty(), "{key} serves no model vendor");
            for id in [format!("apikey:{key}"), format!("apikey:{key}:work")] {
                assert_eq!(category_defaults(&id), ["web-search"], "{id}");
            }
        }
        let without_llm: Vec<_> = API_KEY_PROVIDERS
            .iter()
            .filter(|entry| !entry.categories.contains(&CredentialCategory::LlmProvider))
            .map(|entry| entry.key)
            .collect();
        assert_eq!(
            without_llm,
            SEARCH_KEYS
                .iter()
                .copied()
                .chain(["elevenlabs", "voyage", "klingai", "fal", "replicate"])
                .chain([
                    "bfl",
                    "stability",
                    "recraft",
                    "leonardo",
                    "krea",
                    "freepik",
                    "photoroom",
                    "runway",
                    "luma",
                    "pika",
                    "hedra",
                    "heygen",
                    "d-id",
                    "synthesia",
                    "tavus",
                    "pixverse",
                    "vidu",
                    "higgsfield",
                    "ltx",
                    "sync",
                    "wavespeed",
                    "segmind",
                    "runware",
                    "cartesia",
                    "deepgram",
                    "assemblyai",
                    "speechmatics",
                    "revai",
                    "gladia",
                    "soniox",
                    "resemble",
                    "fish-audio",
                    "murf",
                    "inworld",
                    "rime",
                    "speechify",
                    "topaz",
                    "removebg",
                    "bria",
                    "mureka",
                    "beatoven",
                    "soundverse",
                    "soundraw",
                    "loudly",
                    "ideogram",
                    "wellsaid",
                ])
                .chain(["pagerduty", "github"])
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn media_only_keys_have_no_model_vendors() {
        for key in MEDIA_ONLY_KEYS {
            let row = api_key_provider(key).unwrap();
            assert_eq!(row.default_id, format!("apikey:{key}"));
            assert!(row.serves.is_empty());
            for id in [format!("apikey:{key}"), format!("apikey:{key}:work")] {
                assert_eq!(category_defaults(&id), ["media-provider"], "{id}");
            }
        }
    }

    #[test]
    fn voyage_joins_fusiform_without_model_routing_defaults() {
        let row = api_key_provider("voyage").unwrap();
        assert_eq!(row.fusiform_provider_id, Some("voyage"));
        assert_eq!(row.default_id, "apikey:voyage");
        assert!(row.default_provider_ids.is_empty());
        assert!(row.serves.is_empty());
        for id in ["apikey:voyage", "apikey:voyage:work"] {
            assert_eq!(category_defaults(id), ["embedding-provider"], "{id}");
        }
    }

    #[test]
    fn elevenlabs_checks_the_authenticated_read_only_user_endpoint() {
        let row = api_key_provider("elevenlabs").unwrap();
        assert_eq!(row.fusiform_provider_id, Some("elevenlabs"));
        assert_eq!(row.default_provider_ids, ["elevenlabs"]);
        assert!(matches!(
            row.validation,
            KeyValidation::GetEndpoint {
                url: "https://api.elevenlabs.io/v1/user",
                extra_headers: [],
            }
        ));
        assert_eq!(
            row.hosts_doc,
            "https://elevenlabs.io/docs/api-reference/authentication"
        );
        assert_eq!(
            row.auth,
            Some(AuthDescriptor {
                header: "xi-api-key",
                scheme: AuthScheme::Raw
            })
        );
        assert_eq!(row.hosts, ["api.elevenlabs.io"]);
    }

    #[test]
    fn fal_checks_the_authenticated_read_only_analytics_endpoint() {
        let row = api_key_provider("fal").unwrap();
        assert_eq!(row.default_id, "apikey:fal");
        assert_eq!(row.fusiform_provider_id, Some("fal"));
        assert_eq!(row.default_provider_ids, ["fal"]);
        assert_eq!(row.categories, [CredentialCategory::MediaProvider]);
        assert!(row.serves.is_empty());
        assert_eq!(row.hosts, ["api.fal.ai", "fal.run", "queue.fal.run"]);
        assert_eq!(
            row.hosts_doc,
            "https://fal.ai/docs/api-reference/inference-api/index"
        );
        assert_eq!(
            row.auth,
            Some(AuthDescriptor {
                header: "authorization",
                scheme: AuthScheme::Key,
            })
        );
        assert!(matches!(
            row.validation,
            KeyValidation::GetEndpoint {
                url: "https://api.fal.ai/v1/models/analytics?endpoint_id=fal-ai%2Fflux%2Fdev&limit=1&expand=summary,request_count",
                extra_headers: [],
            }
        ));
    }

    #[test]
    fn key_auth_scheme_serializes_as_key() {
        assert_eq!(serde_json::to_value(AuthScheme::Key).unwrap(), "key");
    }

    #[test]
    fn token_and_basic_auth_schemes_prefix_the_stored_value() {
        for (scheme, wire, header_value) in [
            (AuthScheme::Token, "token", "Token Zm9vOmJhcg=="),
            (AuthScheme::Basic, "basic", "Basic Zm9vOmJhcg=="),
        ] {
            assert_eq!(scheme.wire_name(), wire);
            assert_eq!(serde_json::to_value(scheme).unwrap(), wire);
            assert_eq!(scheme.header_value("Zm9vOmJhcg=="), header_value);
        }
    }

    #[test]
    fn replicate_checks_the_authenticated_read_only_account_endpoint() {
        let row = api_key_provider("replicate").unwrap();
        assert_eq!(row.default_id, "apikey:replicate");
        assert_eq!(row.fusiform_provider_id, Some("replicate"));
        assert_eq!(row.default_provider_ids, ["replicate"]);
        assert_eq!(row.categories, [CredentialCategory::MediaProvider]);
        assert!(row.serves.is_empty());
        assert_eq!(row.hosts, ["api.replicate.com"]);
        assert_eq!(
            row.hosts_doc,
            "https://replicate.com/docs/reference/http#authentication"
        );
        assert_eq!(
            row.auth,
            Some(AuthDescriptor {
                header: "authorization",
                scheme: AuthScheme::Bearer,
            })
        );
        assert!(matches!(
            row.validation,
            KeyValidation::GetEndpoint {
                url: "https://api.replicate.com/v1/account",
                extra_headers: [],
            }
        ));
    }

    #[test]
    fn dual_use_api_key_rows_carry_both_llm_provider_and_web_search_categories() {
        for key in DUAL_USE_KEYS {
            let row = api_key_provider(key).unwrap_or_else(|| panic!("no api-key row {key}"));
            assert_eq!(row.default_id, format!("apikey:{key}"));
            assert_eq!(row.categories, LLM_AND_WEB_SEARCH, "{key}");
            for id in [format!("apikey:{key}"), format!("apikey:{key}:work")] {
                assert_eq!(
                    category_defaults(&id),
                    ["llm-provider", "web-search"],
                    "{id}"
                );
            }
        }
    }

    #[test]
    fn providers_this_table_cannot_hold_are_absent() {
        for key in LEFT_OUT_KEYS {
            assert!(
                api_key_provider(key).is_none(),
                "{key} was left out on purpose"
            );
            let id = format!("apikey:{key}");
            assert!(catalog_match(&id).is_none(), "{id}");
            assert!(category_defaults(&id).is_empty(), "{id}");
        }
    }

    /// The rows stored without a probe, pinned so a row cannot quietly lose its check.
    /// Each has a reason printed at login; an empty one would print a notice that
    /// explains nothing, and one naming where a row was copied from (another
    /// project's catalog) tells the operator nothing about the provider.
    #[test]
    fn unvalidated_rows_are_exactly_the_ones_without_a_usable_probe() {
        let unvalidated: Vec<_> = API_KEY_PROVIDERS
            .iter()
            .filter_map(|entry| match entry.validation {
                KeyValidation::Unvalidated { reason } => {
                    assert!(!reason.trim().is_empty(), "{} has no reason", entry.key);
                    assert!(
                        !reason.to_ascii_lowercase().contains("oh-my-pi"),
                        "{} reason names the source catalog, not the provider: {reason}",
                        entry.key
                    );
                    Some(entry.key)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            unvalidated,
            [
                "cline-pass",
                "commandcode",
                "ollama-cloud",
                "opencode-go",
                "opencode-zen",
                "qianfan",
                "typesafe",
                "vercel-ai-gateway",
                "kimi-for-coding",
                "tavily",
                "kagi",
                "exa",
                "parallel",
                "brave",
                "jina",
                "searxng",
                "agentrouter",
                "bailing",
                "drun",
                "echo",
                "google-vertex",
                "inferx",
                "modelis",
                "modelscope",
                "poolside",
                "regolo-ai",
                "scaleway",
                "stackit",
                "volcengine-coding-plan",
                "cheapllm",
                "frequency",
                "hostinger-router",
                "inferris",
                "oathbreaker",
                "refuseless",
                "turion",
                "zerogpu",
                "zro",
                "decisionmodels",
                "gnani",
                "kimchi",
                "pixverse",
                "higgsfield",
                "ltx",
                "runware",
                "rime",
                "bria",
                "beatoven",
                "soundraw",
                "wellsaid",
                "pagerduty",
            ]
        );
    }

    /// Fireworks' `/inference/v1/models` lists the caller's DEPLOYED models and answers
    /// 500 for an account with none, so probing it flags valid keys. The serverless
    /// catalog listing only needs the key to authenticate.
    #[test]
    fn fireworks_is_probed_on_the_serverless_catalog_not_the_deployment_listing() {
        let row = api_key_provider("fireworks-ai").expect("the fireworks-ai row");
        assert_eq!(
            row.validation,
            KeyValidation::GetEndpoint {
                url: "https://api.fireworks.ai/v1/accounts/fireworks/models?filter=supports_serverless%3Dtrue&pageSize=1",
                extra_headers: &[],
            }
        );
    }

    #[test]
    fn embedding_provider_round_trips_through_catalog_vocabulary() {
        assert_eq!(
            CredentialCategory::EmbeddingProvider.as_str(),
            "embedding-provider"
        );
        assert_eq!(
            CredentialCategory::ALL
                .iter()
                .find(|category| category.as_str() == "embedding-provider"),
            Some(&CredentialCategory::EmbeddingProvider),
        );
    }

    #[test]
    fn closed_vocabularies_pin_every_variant_and_wire_spelling() {
        assert_eq!(
            CredentialCategory::ALL
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>(),
            [
                "llm-provider",
                "llm-gateway",
                "data-warehouse",
                "cloud-infrastructure",
                "web-search",
                "media-provider",
                "embedding-provider",
                "connector",
                "chat-bot",
            ]
        );
        assert_eq!(
            ModelVendor::ALL
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>(),
            [
                "anthropic",
                "openai",
                "google",
                "xai",
                "deepseek",
                "mistral",
                "moonshot",
                "zhipu",
                "meta",
                "qwen",
                "perplexity",
                "nvidia",
                "minimax",
                "xiaomi",
                "stepfun",
                "inception",
            ]
        );
    }

    #[test]
    fn api_key_catalog_keys_are_unique() {
        let mut keys = HashSet::new();
        for row in API_KEY_PROVIDERS {
            assert!(
                keys.insert(row.key),
                "duplicate API-key catalog key: {}",
                row.key
            );
        }
    }

    #[test]
    fn catalog_categories_are_valid_and_default_id_sets_are_disjoint() {
        for category in API_KEY_PROVIDERS
            .iter()
            .flat_map(|entry| entry.categories)
            .chain(LOGIN_PROVIDERS.iter().flat_map(|entry| entry.categories))
        {
            assert!(
                valid_category_name(category.as_str()),
                "invalid catalog category {}",
                category.as_str()
            );
        }
        let api: HashSet<_> = API_KEY_PROVIDERS
            .iter()
            .map(|entry| entry.default_id)
            .collect();
        for entry in LOGIN_PROVIDERS {
            assert!(
                !api.contains(entry.default_id),
                "cross-catalog default id collision: {}",
                entry.default_id
            );
        }
    }

    /// THE NATIVE FAMILY IS THE GRANT AXIS; `serves` AND THE PURPOSE CATEGORY ARE NOT.
    ///
    /// A consumer that sends tokens to one provider's own endpoints needs a selector that
    /// reaches exactly the credentials speaking that protocol. `serves` doesn't: it names
    /// every row that can serve a vendor's models, API keys and other providers' logins
    /// included. Nor does the purpose category `llm-provider`, which reaches every model
    /// credential. A plugin that only speaks Claude OAuth, granted either of those, could
    /// read keys it never uses, and filtering on the consumer side doesn't shrink what the
    /// grant allows. The `<protocol>-native` categories below are that narrower axis.
    #[test]
    fn the_native_family_separates_protocol_from_purpose_and_from_serves() {
        // Same purpose, same served vendor, three different protocols.
        assert!(category_defaults("oauth:anthropic").contains(&"anthropic-native".to_owned()));
        assert!(category_defaults("oauth:cursor").contains(&"cursor-native".to_owned()));
        assert!(category_defaults("antigravity:google").contains(&"antigravity-native".to_owned()));

        // A STATIC KEY JOINS NO FAMILY. apikey:openrouter serves Anthropic models and
        // speaks no refresh protocol, so a native-family grant must not reach it.
        assert_eq!(native_family_category("apikey:openrouter"), None);
        assert!(!category_defaults("apikey:openrouter")
            .iter()
            .any(|category| category.ends_with("-native")));

        // AND AN UNRECOGNISED METHOD JOINS NONE EITHER. `default_refresh_adapter` reads a
        // missing method as legacy oauth, which would invent `notes-native` here.
        assert_eq!(native_family_category("apple:notes"), None);

        // FUTURE ACCOUNTS ARE COVERED WITH NO OPERATOR ACTION: the family is derived from
        // the id, so a new account stamps itself at creation.
        assert_eq!(
            native_family_category("oauth:anthropic:someone-new"),
            Some("anthropic-native".to_owned())
        );

        // Every emitted name must be selectable by a grant, or it reads as coverage in
        // `ck auth categories` while reaching nothing.
        for id in [
            "oauth:anthropic",
            "chatgpt:openai",
            "copilot:github",
            "antigravity:google",
            "github_app:some-app",
        ] {
            if let Some(category) = native_family_category(id) {
                assert!(valid_category_name(&category), "{id} -> {category}");
            }
        }
        // github_app carries an underscore the grammar rejects, so it must be normalised
        // rather than dropped.
        assert_eq!(
            native_family_category("github_app:some-app"),
            Some("github-app-native".to_owned())
        );
    }

    #[test]
    fn serves_and_categories_use_one_catalog_match() {
        assert_eq!(serves_for("oauth:anthropic:fourth"), &[Anthropic]);
        assert_eq!(
            category_defaults("oauth:anthropic:fourth"),
            ["llm-provider", "anthropic-native"]
        );
        assert!(serves_for("oauth:snowflake").is_empty());
        assert_eq!(
            category_defaults("oauth:snowflake"),
            ["data-warehouse", "snowflake-native"]
        );
        assert!(serves_for("amazon-bedrock:main").is_empty());
        assert!(category_defaults("amazon-bedrock:main").is_empty());
        assert!(serves_for("apikey:openrouter").contains(&Anthropic));
    }

    #[test]
    fn credential_type_is_total_over_both_catalogs() {
        for default_id in API_KEY_PROVIDERS
            .iter()
            .map(|entry| entry.default_id)
            .chain(LOGIN_PROVIDERS.iter().map(|entry| entry.default_id))
        {
            assert_ne!(
                credential_type(default_id),
                "unknown",
                "catalog id maps to unknown: {default_id}"
            );
        }
        for (id, expected) in [
            ("copilot:github", "oauth"),
            ("oauth:cursor", "oauth"),
            ("oauth:devin", "oauth"),
            ("oauth:digitalocean", "oauth"),
            ("oauth:snowflake", "oauth"),
            ("cookie:x", "cookie"),
            ("signing:x", "signing"),
            ("kem:x", "kem"),
            ("github_app:x", "github_app"),
            ("apple:x", "apple"),
        ] {
            assert_eq!(credential_type(id), expected);
        }
    }

    /// A code-display redirect is unusable without instructions describing the code,
    /// so the pair moves together — asserted over the WHOLE table rather than for the
    /// one row that has it. A row setting only the URL would send the operator to a
    /// page showing a code while the prompt asked for an address bar; a row setting
    /// only the prompt would print instructions for a page nobody is looking at.
    #[test]
    fn a_code_display_redirect_and_its_paste_prompt_are_set_together() {
        for entry in LOGIN_PROVIDERS {
            assert_eq!(
                entry.code_redirect_uri.is_some(),
                entry.code_paste_prompt.is_some(),
                "{}: code_redirect_uri and code_paste_prompt must both be set or both be absent",
                entry.key
            );
        }
        let carrying_a_code_redirect: Vec<_> = LOGIN_PROVIDERS
            .iter()
            .filter(|entry| entry.code_redirect_uri.is_some())
            .map(|entry| entry.key)
            .collect();
        assert_eq!(
            carrying_a_code_redirect,
            ["anthropic"],
            "a code-display redirect is a redirect the provider ACTUALLY registered, \
             never a console URL that looks plausible: an unregistered one is refused \
             at the authorize step, so adding a row here means someone verified it"
        );

        let anthropic = login_provider("anthropic").expect("the anthropic row");
        assert_eq!(
            anthropic.code_redirect_uri,
            Some("https://platform.claude.com/oauth/code/callback")
        );
        // Both redirects are registered on the same app, and they must stay distinct:
        // equal values would make the no-listener path send the loopback redirect
        // again, which is the defect this field exists to fix.
        assert_eq!(anthropic.redirect_uri, "http://localhost:54545/callback");
        assert!(
            anthropic
                .code_paste_prompt
                .expect("the anthropic code prompt")
                .contains("code#state"),
            "the prompt for a code-display redirect must name the shape the page renders"
        );
    }
}

#[cfg(test)]
mod source_ownership_tests {
    use super::*;

    #[test]
    fn serves_assignments_are_exact_for_every_catalog_entry() {
        let api: Vec<_> = API_KEY_PROVIDERS
            .iter()
            .map(|entry| {
                (
                    entry.key,
                    entry
                        .serves
                        .iter()
                        .map(|value| value.as_str())
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            api,
            vec![
                (
                    "kiro",
                    vec!["anthropic", "deepseek", "qwen", "zhipu", "minimax"]
                ),
                ("zai", vec!["zhipu"]),
                (
                    "openrouter",
                    ModelVendor::ALL.iter().map(|v| v.as_str()).collect()
                ),
                ("deepseek", vec!["deepseek"]),
                ("cerebras", vec!["meta", "qwen", "openai"]),
                (
                    "fireworks-ai",
                    vec!["meta", "qwen", "deepseek", "mistral", "openai"]
                ),
                (
                    "groq",
                    vec!["meta", "qwen", "openai", "moonshot", "mistral"]
                ),
                ("mistral", vec!["mistral"]),
                (
                    "together",
                    vec!["meta", "qwen", "deepseek", "mistral", "openai", "moonshot"]
                ),
                ("perplexity", vec!["perplexity"]),
                ("moonshot", vec!["moonshot"]),
                (
                    "huggingface",
                    vec!["meta", "qwen", "deepseek", "mistral", "openai", "moonshot", "zhipu"]
                ),
                (
                    "nvidia",
                    vec!["nvidia", "meta", "qwen", "deepseek", "mistral", "openai", "moonshot"]
                ),
                ("xai", vec!["xai"]),
                ("openai", vec!["openai"]),
                ("google", vec!["google"]),
                ("anthropic", vec!["anthropic"]),
                ("inception", vec!["inception"]),
                (
                    "cloudflare-workers-ai",
                    vec![
                        "openai", "google", "deepseek", "mistral", "moonshot", "zhipu", "meta",
                        "qwen", "nvidia"
                    ]
                ),
                ("abliteration", vec!["zhipu"]),
                (
                    "aiand",
                    vec!["openai", "google", "deepseek", "moonshot", "zhipu", "qwen"]
                ),
                (
                    "baseten",
                    vec!["openai", "deepseek", "moonshot", "zhipu", "nvidia"]
                ),
                ("charm-hyper", vec!["google", "moonshot", "zhipu"]),
                (
                    "cline-pass",
                    vec![
                        "google", "deepseek", "moonshot", "zhipu", "meta", "qwen", "minimax",
                        "xiaomi"
                    ]
                ),
                (
                    "commandcode",
                    vec![
                        "anthropic",
                        "openai",
                        "google",
                        "xai",
                        "deepseek",
                        "moonshot",
                        "zhipu",
                        "meta",
                        "qwen",
                        "nvidia",
                        "minimax",
                        "xiaomi",
                        "stepfun"
                    ]
                ),
                (
                    "deepinfra",
                    vec![
                        "anthropic",
                        "openai",
                        "google",
                        "deepseek",
                        "mistral",
                        "moonshot",
                        "zhipu",
                        "meta",
                        "qwen",
                        "nvidia",
                        "minimax",
                        "xiaomi"
                    ]
                ),
                ("firepass", vec!["moonshot", "zhipu"]),
                ("gmi-cloud", vec!["deepseek"]),
                ("meta", vec!["meta"]),
                ("minimax-code", vec!["minimax"]),
                ("minimax-code-cn", vec!["minimax"]),
                (
                    "nanogpt",
                    ModelVendor::ALL.iter().map(|v| v.as_str()).collect()
                ),
                (
                    "novita",
                    vec![
                        "openai", "google", "deepseek", "mistral", "moonshot", "zhipu", "meta",
                        "qwen", "nvidia", "minimax", "xiaomi", "stepfun"
                    ]
                ),
                (
                    "ollama-cloud",
                    vec![
                        "openai", "google", "deepseek", "mistral", "moonshot", "zhipu", "qwen",
                        "nvidia", "minimax"
                    ]
                ),
                (
                    "opencode-go",
                    vec![
                        "openai", "xai", "deepseek", "moonshot", "zhipu", "meta", "qwen",
                        "minimax", "xiaomi"
                    ]
                ),
                (
                    "opencode-zen",
                    vec![
                        "anthropic",
                        "openai",
                        "google",
                        "xai",
                        "deepseek",
                        "moonshot",
                        "zhipu",
                        "meta",
                        "qwen",
                        "nvidia",
                        "minimax",
                        "xiaomi"
                    ]
                ),
                ("qianfan", vec!["deepseek"]),
                ("qwen-portal", vec!["qwen"]),
                ("sakana", vec![]),
                ("siliconflow", vec!["zhipu"]),
                ("siliconflow-cn", vec!["deepseek"]),
                ("singularityapi-dev", vec!["deepseek", "moonshot", "zhipu"]),
                ("singularityapi-tech", vec!["deepseek"]),
                ("stepfun", vec!["stepfun"]),
                (
                    "synthetic",
                    vec!["openai", "deepseek", "moonshot", "zhipu", "qwen", "nvidia"]
                ),
                ("typesafe", vec![]),
                (
                    "umans",
                    vec!["deepseek", "moonshot", "zhipu", "qwen", "xiaomi"]
                ),
                (
                    "venice",
                    vec![
                        "anthropic",
                        "openai",
                        "google",
                        "xai",
                        "deepseek",
                        "mistral",
                        "moonshot",
                        "zhipu",
                        "meta",
                        "qwen",
                        "nvidia",
                        "minimax",
                        "xiaomi"
                    ]
                ),
                (
                    "vercel-ai-gateway",
                    ModelVendor::ALL.iter().map(|v| v.as_str()).collect()
                ),
                (
                    "wafer-serverless",
                    vec!["deepseek", "moonshot", "zhipu", "qwen", "minimax"]
                ),
                ("xiaomi-token-plan-ams", vec!["xiaomi"]),
                ("xiaomi-token-plan-cn", vec!["xiaomi"]),
                ("xiaomi-token-plan-sgp", vec!["xiaomi"]),
                ("yolo-auto", vec!["deepseek", "qwen"]),
                (
                    "zenmux",
                    vec![
                        "anthropic",
                        "openai",
                        "google",
                        "xai",
                        "deepseek",
                        "mistral",
                        "moonshot",
                        "zhipu",
                        "meta",
                        "qwen",
                        "minimax",
                        "xiaomi",
                        "stepfun"
                    ]
                ),
                ("zhipu-coding-plan", vec!["zhipu"]),
                ("kimi-for-coding", vec!["moonshot"]),
                ("tavily", vec![]),
                ("kagi", vec![]),
                ("exa", vec![]),
                ("parallel", vec![]),
                ("brave", vec![]),
                ("firecrawl", vec![]),
                ("jina", vec![]),
                ("tinyfish", vec![]),
                ("searxng", vec![]),
                ("elevenlabs", vec![]),
                ("302ai", vec![]),
                ("abacus", vec![]),
                ("above", vec![]),
                ("agentrouter", vec![]),
                ("agnes", vec![]),
                ("ai-router", vec![]),
                ("aihubmix", vec![]),
                ("aimlapi", vec![]),
                ("ainetcafe", vec![]),
                ("aixy", vec![]),
                ("aki-io", vec![]),
                ("alibaba", vec![]),
                ("alibaba-cn", vec![]),
                ("alibaba-coding-plan", vec![]),
                ("alibaba-coding-plan-cn", vec![]),
                ("alibaba-token-plan", vec![]),
                ("alibaba-token-plan-cn", vec![]),
                ("ambient", vec![]),
                ("amd", vec![]),
                ("anyapi", vec![]),
                ("arcee", vec![]),
                ("auriko", vec![]),
                ("bailing", vec![]),
                ("bee", vec![]),
                ("berget", vec![]),
                ("blueclaw", vec![]),
                ("bothub", vec![]),
                ("boundless", vec![]),
                ("chutes", vec![]),
                ("claudinio", vec![]),
                ("cloudferro-sherlock", vec![]),
                ("cohere", vec![]),
                ("coralbricks", vec![]),
                ("cortecs", vec![]),
                ("crossmodel", vec![]),
                ("crusoe", vec![]),
                ("daoxe", vec![]),
                ("digitalocean", vec![]),
                ("dinference", vec![]),
                ("drun", vec![]),
                ("echo", vec![]),
                ("edenai", vec![]),
                ("empiriolabs", vec![]),
                ("engy", vec![]),
                ("evroc", vec![]),
                ("fastrouter", vec![]),
                ("freemodel", vec![]),
                ("friendli", vec![]),
                ("frogbot", vec![]),
                ("google-vertex", vec![]),
                ("greenpt", vec![]),
                ("helicone", vec![]),
                ("hopper", vec![]),
                ("hpc-ai", vec![]),
                ("impossibl", vec![]),
                ("inceptron", vec![]),
                ("inco", vec![]),
                ("infer", vec![]),
                ("inference", vec![]),
                ("inferx", vec![]),
                ("infomaniak", vec![]),
                ("io-net", vec![]),
                ("iteracompute", vec![]),
                ("jalapeno", vec![]),
                ("jiekou", vec![]),
                ("kenari", vec![]),
                ("kilo", vec![]),
                ("kimi-code-plan-cn", vec![]),
                ("klokintegration", vec![]),
                ("kosmik", vec![]),
                ("liquid", vec![]),
                ("llmgateway", vec![]),
                ("llmgateway-providers", vec![]),
                ("llmtr", vec![]),
                ("longcat", vec![]),
                ("lowrouter", vec![]),
                ("lucidquery", vec![]),
                ("meganova", vec![]),
                ("melious", vec![]),
                ("merge-gateway", vec![]),
                ("minimax", vec![]),
                ("minimax-cn", vec![]),
                ("mixlayer", vec![]),
                ("moark", vec![]),
                ("model-oracle-ai", vec![]),
                ("modular", vec![]),
                ("moonshotai-cn", vec![]),
                ("morph", vec![]),
                ("munito", vec![]),
                ("munito-eu", vec![]),
                ("nan", vec![]),
                ("nearai", vec![]),
                ("nebius", vec![]),
                ("neuralwatt", vec![]),
                ("ofox", vec![]),
                ("opper", vec![]),
                ("orcarouter", vec![]),
                ("ovhcloud", vec![]),
                ("pareto", vec![]),
                ("pendra", vec![]),
                ("perplexity-agent", vec![]),
                ("pioneer", vec![]),
                ("poe", vec![]),
                ("prime", vec![]),
                ("privatemode-ai", vec![]),
                ("qiniu-ai", vec![]),
                ("reflection", vec![]),
                ("requesty", vec![]),
                ("runinfra", vec![]),
                ("salad-cloud", vec![]),
                ("sambanova", vec![]),
                ("sarvam", vec![]),
                ("standardcompute", vec![]),
                ("stepfun-cn", vec![]),
                ("stepfun-ai-step-plan", vec![]),
                ("stepfun-step-plan", vec![]),
                ("subconscious", vec![]),
                ("submodel", vec![]),
                ("tempr", vec![]),
                ("tensorx", vec![]),
                ("the-grid-ai", vec![]),
                ("thinkingmachines", vec![]),
                ("tinfoil", vec![]),
                ("tokengo", vec![]),
                ("trustedrouter", vec![]),
                ("unorouter", vec![]),
                ("upstage", vec![]),
                ("vivgrid", vec![]),
                ("volcengine", vec![]),
                ("voyage", vec![]),
                ("vultr", vec![]),
                ("wallaby", vec![]),
                ("wally", vec![]),
                ("wandb", vec![]),
                ("xiaomi", vec![]),
                ("xpersona", vec![]),
                ("zai-api", vec![]),
                ("zeldoc", vec![]),
                ("zenifra", vec![]),
                ("zhipuai", vec![]),
                ("modelis", vec![]),
                ("modelscope", vec![]),
                ("poolside", vec![]),
                ("regolo-ai", vec![]),
                ("scaleway", vec![]),
                ("sensenova", vec![]),
                ("stackit", vec![]),
                ("vancine", vec![]),
                ("volcengine-coding-plan", vec![]),
                ("byteplus", vec![]),
                ("abliteratedllm", vec![]),
                ("adaption", vec![]),
                ("adzuki", vec![]),
                ("aigrow", vec![]),
                ("aipg", vec![]),
                ("aistupidlevel", vec![]),
                ("anonrouter", vec![]),
                ("apiko", vec![]),
                ("augure", vec![]),
                ("autarcho", vec![]),
                ("bumo", vec![]),
                ("cheapaimodel", vec![]),
                ("cheapest-token", vec![]),
                ("cheapllm", vec![]),
                ("cloudcode", vec![]),
                ("concentrate", vec![]),
                ("confidential-ai", vec![]),
                ("dothoosh", vec![]),
                ("doubleword", vec![]),
                ("entrim", vec![]),
                ("ezkielyna", vec![]),
                ("fiftyx", vec![]),
                ("fortytwo", vec![]),
                ("frequency", vec![]),
                ("gisoo", vec![]),
                ("graphn", vec![]),
                ("hostinger-router", vec![]),
                ("hubris", vec![]),
                ("inferall", vec![]),
                ("inference-coop", vec![]),
                ("inferenceapis", vec![]),
                ("inferris", vec![]),
                ("infersia", vec![]),
                ("isoquant", vec![]),
                ("joingonka", vec![]),
                ("jzstoken", vec![]),
                ("keln", vec![]),
                ("kitani", vec![]),
                ("klavo", vec![]),
                ("korouter", vec![]),
                ("kunavo", vec![]),
                ("lithosai", vec![]),
                ("logits", vec![]),
                ("lyceum", vec![]),
                ("mallard", vec![]),
                ("moneo", vec![]),
                ("nokeep", vec![]),
                ("oathbreaker", vec![]),
                ("obscurify", vec![]),
                ("outerlabs", vec![]),
                ("paraloncloud", vec![]),
                ("phala", vec![]),
                ("phase", vec![]),
                ("powerspring", vec![]),
                ("primalabs", vec![]),
                ("proxystacks", vec![]),
                ("refuseless", vec![]),
                ("ruapi", vec![]),
                ("runcrate", vec![]),
                ("sagg", vec![]),
                ("sandbase", vec![]),
                ("sokkan", vec![]),
                ("sparrowcodes", vec![]),
                ("steadyrouter", vec![]),
                ("stepping-stone", vec![]),
                ("superbot-gg", vec![]),
                ("synthorai", vec![]),
                ("teamorouter", vec![]),
                ("therouter", vec![]),
                ("toapis", vec![]),
                ("tokenify", vec![]),
                ("tokenlab", vec![]),
                ("tokenwatt", vec![]),
                ("trustedtokens", vec![]),
                ("turion", vec![]),
                ("uncensuredai", vec![]),
                ("unrestricted", vec![]),
                ("uplinkswitch", vec![]),
                ("verda", vec![]),
                ("watt", vec![]),
                ("xxapi", vec![]),
                ("zerogpu", vec![]),
                ("zro", vec![]),
                ("decisionmodels", vec![]),
                ("huawei-maas", vec![]),
                ("meragpt", vec![]),
                ("nodecode", vec![]),
                ("rayline", vec![]),
                ("amd-tokenlab", vec![]),
                ("gnani", vec![]),
                ("kimchi", vec![]),
                ("saygm", vec![]),
                ("subq", vec![]),
                ("tokenharbor", vec![]),
                ("respan", vec![]),
                ("klingai", vec![]),
                ("fal", vec![]),
                ("replicate", vec![]),
                ("bfl", vec![]),
                ("stability", vec![]),
                ("recraft", vec![]),
                ("leonardo", vec![]),
                ("krea", vec![]),
                ("freepik", vec![]),
                ("photoroom", vec![]),
                ("runway", vec![]),
                ("luma", vec![]),
                ("pika", vec![]),
                ("hedra", vec![]),
                ("heygen", vec![]),
                ("d-id", vec![]),
                ("synthesia", vec![]),
                ("tavus", vec![]),
                ("pixverse", vec![]),
                ("vidu", vec![]),
                ("higgsfield", vec![]),
                ("ltx", vec![]),
                ("sync", vec![]),
                ("wavespeed", vec![]),
                ("segmind", vec![]),
                ("runware", vec![]),
                ("cartesia", vec![]),
                ("deepgram", vec![]),
                ("assemblyai", vec![]),
                ("speechmatics", vec![]),
                ("revai", vec![]),
                ("gladia", vec![]),
                ("soniox", vec![]),
                ("resemble", vec![]),
                ("fish-audio", vec![]),
                ("murf", vec![]),
                ("inworld", vec![]),
                ("rime", vec![]),
                ("speechify", vec![]),
                ("topaz", vec![]),
                ("removebg", vec![]),
                ("bria", vec![]),
                ("mureka", vec![]),
                ("beatoven", vec![]),
                ("soundverse", vec![]),
                ("soundraw", vec![]),
                ("loudly", vec![]),
                ("ideogram", vec![]),
                ("wellsaid", vec![]),
                ("pagerduty", vec![]),
                ("github", vec![]),
            ]
        );
        let login: Vec<_> = LOGIN_PROVIDERS
            .iter()
            .map(|entry| {
                (
                    entry.default_id,
                    entry
                        .serves
                        .iter()
                        .map(|value| value.as_str())
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            login,
            vec![
                ("oauth:anthropic", vec!["anthropic"]),
                ("chatgpt:openai", vec!["openai"]),
                ("oauth:xai", vec!["xai"]),
                (
                    "copilot:github",
                    vec!["openai", "anthropic", "google", "xai"]
                ),
                ("oauth:kimi", vec!["moonshot"]),
                ("oauth:meta", vec!["meta"]),
                ("oauth:google", vec!["google"]),
                ("oauth:google-workspace", vec![]),
                ("oauth:slack", vec![]),
                ("antigravity:google", vec!["google", "anthropic", "openai"]),
                ("oauth:cursor", vec!["anthropic", "openai", "google", "xai"]),
                ("oauth:devin", vec![]),
                ("oauth:snowflake", vec![]),
                ("oauth:digitalocean", vec![]),
                ("oauth:notion", vec![]),
                ("oauth:linear", vec![]),
                ("oauth:atlassian", vec![]),
                ("oauth:canva", vec![]),
                ("oauth:stripe", vec![]),
                ("oauth:vercel", vec![]),
                ("oauth:figma", vec![]),
                ("oauth:supabase", vec![]),
                ("oauth:mcp", vec![]),
            ]
        );
    }
}

#[cfg(test)]
mod key_label_tests {
    use super::*;

    #[test]
    fn fireworks_placeholder_uses_the_provider_key_prefix() {
        let fireworks = API_KEY_PROVIDERS
            .iter()
            .find(|entry| entry.default_id == "apikey:fireworks-ai")
            .unwrap();
        assert!(fireworks.placeholder.starts_with("fw_"));
    }
}
