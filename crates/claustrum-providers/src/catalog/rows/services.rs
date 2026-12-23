//! Search, media, and related service rows.

use super::super::*;

pub(super) const SERVICES: &[ApiKeyProvider] = &[
    ApiKeyProvider {
        key: "tavily",
        fusiform_provider_id: Some("tavily"),
        auth: Some(BEARER_AUTH),
        hosts: &["api.tavily.com"],
        hosts_doc: "https://docs.tavily.com/documentation/api-reference/endpoint/search",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "Tavily",
        default_id: "apikey:tavily",
        dashboard_url: "https://app.tavily.com/home",
        placeholder: "tvly-...",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::Unvalidated {
            reason: "no known Tavily endpoint reliably rejects a bad key without cost, so a wrong key shows up on first use",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // oh-my-pi auth/kagi.kdl. A web search API, not a model provider.
    ApiKeyProvider {
        key: "kagi",
        fusiform_provider_id: Some("kagi"),
        auth: None,
        hosts: &["kagi.com"],
        hosts_doc: "https://help.kagi.com/kagi/api/api-portal.html",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "Kagi",
        default_id: "apikey:kagi",
        dashboard_url: "https://kagi.com/settings/api",
        placeholder: "KG_...",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::Unvalidated {
            reason: "no known Kagi endpoint reliably rejects a bad key without cost, so a wrong key shows up on first use",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // oh-my-pi auth/exa.kdl. A web search API, not a model provider.
    ApiKeyProvider {
        key: "exa",
        fusiform_provider_id: Some("exa"),
        auth: Some(AuthDescriptor { header: "x-api-key", scheme: AuthScheme::Raw }),
        hosts: &["api.exa.ai"],
        hosts_doc: "https://docs.exa.ai/reference/search",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "Exa",
        default_id: "apikey:exa",
        dashboard_url: "https://dashboard.exa.ai/api-keys",
        placeholder: "API key",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::Unvalidated {
            reason: "no known Exa endpoint reliably rejects a bad key without cost, so a wrong key shows up on first use",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // oh-my-pi auth/parallel.kdl. A web search API, not a model provider.
    ApiKeyProvider {
        key: "parallel",
        fusiform_provider_id: Some("parallel"),
        auth: Some(AuthDescriptor { header: "x-api-key", scheme: AuthScheme::Raw }),
        hosts: &["api.parallel.ai"],
        hosts_doc: "https://docs.parallel.ai/api-reference/search",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "Parallel",
        default_id: "apikey:parallel",
        dashboard_url: "https://platform.parallel.ai/settings?tab=api-keys",
        placeholder: "sk_...",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::Unvalidated {
            reason: "no known Parallel endpoint reliably rejects a bad key without cost, so a wrong key shows up on first use",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // Brave documents this header and endpoint, but not a distinct bad-key response; keep
    // the credential unchecked instead of treating every authorization refusal as a bad key.
    // https://api-dashboard.search.brave.com/documentation/guides/authentication
    // https://api-dashboard.search.brave.com/api-reference/web/search/get
    ApiKeyProvider {
        key: "brave",
        fusiform_provider_id: Some("brave"),
        auth: Some(AuthDescriptor { header: "x-subscription-token", scheme: AuthScheme::Raw }),
        hosts: &["api.search.brave.com"],
        hosts_doc: "https://api-dashboard.search.brave.com/documentation/guides/authentication",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "Brave Search",
        default_id: "apikey:brave",
        dashboard_url: "https://api-dashboard.search.brave.com/app/keys",
        placeholder: "API key",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::Unvalidated {
            reason: "Brave documents no distinct invalid-key response for its Search API",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // Firecrawl documents the exact invalid-token message on its read-only credit-usage route.
    // https://docs.firecrawl.dev/api-reference/introduction
    // https://docs.firecrawl.dev/api-reference/endpoint/credit-usage
    // https://docs.firecrawl.dev/api-reference/errors
    ApiKeyProvider {
        key: "firecrawl",
        fusiform_provider_id: Some("firecrawl"),
        auth: Some(BEARER_AUTH),
        hosts: &["api.firecrawl.dev"],
        hosts_doc: "https://docs.firecrawl.dev/api-reference/introduction",
        invalid_key: Some(InvalidKeyEvidence { status: 401, error_code: None, error_code_field: None }),
        default_provider_ids: &[],
        display_name: "Firecrawl",
        default_id: "apikey:firecrawl",
        dashboard_url: "https://www.firecrawl.dev/app/api-keys",
        placeholder: "fc-...",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::FirecrawlCreditUsage {
            url: "https://api.firecrawl.dev/v2/team/credit-usage",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // Jina documents bearer auth but no unique invalid-key response, so do not use a
    // metered embedding request as a login probe.
    // https://docs.jina.ai/embedding-api
    ApiKeyProvider {
        key: "jina",
        fusiform_provider_id: Some("jina"),
        auth: Some(BEARER_AUTH),
        hosts: &["api.jina.ai", "eu.r.jina.ai", "eu.s.jina.ai", "r.jina.ai", "s.jina.ai"],
        hosts_doc: "https://docs.jina.ai/embedding-api",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "Jina AI",
        default_id: "apikey:jina",
        dashboard_url: "https://jina.ai/?sui=apikey",
        placeholder: "jina_...",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::Unvalidated {
            reason: "Jina's public API docs do not specify a distinct invalid-key response",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // TinyFish's wallet read is authenticated with X-API-Key and documents
    // INVALID_API_KEY separately from the missing-key response.
    // https://docs.tinyfish.ai/authentication
    // https://docs.tinyfish.ai/error-codes
    ApiKeyProvider {
        key: "tinyfish",
        fusiform_provider_id: Some("tinyfish"),
        auth: Some(AuthDescriptor { header: "x-api-key", scheme: AuthScheme::Raw }),
        hosts: &["agent.tinyfish.ai", "api.browser.tinyfish.ai", "api.fetch.tinyfish.ai", "api.search.tinyfish.ai", "api.tinyfish.ai"],
        hosts_doc: "https://docs.tinyfish.ai/authentication",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "TinyFish",
        default_id: "apikey:tinyfish",
        dashboard_url: "https://agent.tinyfish.ai/api-keys",
        placeholder: "API key",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::TinyFishWallet {
            url: "https://api.tinyfish.ai/v1/wallet",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    // SearXNG instances are self-hosted; only instances requiring an API key need a stored key.
    ApiKeyProvider {
        key: "searxng",
        fusiform_provider_id: Some("searxng"),
        auth: None,
        hosts: &[],
        hosts_doc: "https://docs.searxng.org/dev/search_api.html",
        invalid_key: None,
        default_provider_ids: &[],
        display_name: "SearXNG",
        default_id: "apikey:searxng",
        dashboard_url: "https://docs.searxng.org/admin/settings/settings.html",
        placeholder: "API key",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::Unvalidated {
            reason: "SearXNG is self-hosted, so there is no shared endpoint to check a key against; a wrong key shows up on first use",
        },
        categories: WEB_SEARCH,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
    ApiKeyProvider {
        key: "elevenlabs",
        fusiform_provider_id: Some("elevenlabs"),
        auth: Some(AuthDescriptor { header: "xi-api-key", scheme: AuthScheme::Raw }),
        hosts: &["api.elevenlabs.io"],
        hosts_doc: "https://elevenlabs.io/docs/api-reference/authentication",
        invalid_key: Some(InvalidKeyEvidence { status: 401, error_code: Some("unauthorized"), error_code_field: Some("/detail/code") }),
        default_provider_ids: &["elevenlabs"],
        display_name: "ElevenLabs",
        default_id: "apikey:elevenlabs",
        dashboard_url: "https://elevenlabs.io/app/settings/api-keys",
        placeholder: "API key",
        entry: KeyEntry::AsPasted,
        validation: KeyValidation::GetEndpoint {
            url: "https://api.elevenlabs.io/v1/user",
            extra_headers: &[],
        },
        categories: MEDIA,
        serves: &[],
        org_id_header: None,
        account_id_prompt: None,
    },
];

pub(super) const DECEMBER_SERVICES: &[ApiKeyProvider] = &[ApiKeyProvider {
    key: "klingai",
    fusiform_provider_id: Some("klingai"),
    auth: Some(BEARER_AUTH),
    hosts: &["api-singapore.klingai.com"],
    hosts_doc: "https://kling.ai/document-api/api/video/4-0/text-to-video",
    invalid_key: Some(InvalidKeyEvidence {
        status: 401,
        error_code: None,
        error_code_field: None,
    }),
    default_provider_ids: &[],
    display_name: "Kling AI",
    default_id: "apikey:klingai",
    dashboard_url: "https://kling.ai/dev/api-key",
    placeholder: "API key",
    entry: KeyEntry::AsPasted,
    validation: KeyValidation::GetEndpoint {
        url: "https://api-singapore.klingai.com/tasks?task_ids=999999999999999999",
        extra_headers: &[("content-type", "application/json")],
    },
    categories: MEDIA,
    serves: &[],
    org_id_header: None,
    account_id_prompt: None,
}, ApiKeyProvider {
    key: "fal",
    fusiform_provider_id: Some("fal"),
    auth: Some(AuthDescriptor { header: "authorization", scheme: AuthScheme::Key }),
    hosts: &["api.fal.ai", "fal.run", "queue.fal.run"],
    hosts_doc: "https://fal.ai/docs/api-reference/inference-api/index",
    invalid_key: None,
    default_provider_ids: &["fal"],
    display_name: "fal.ai",
    default_id: "apikey:fal",
    dashboard_url: "https://fal.ai/dashboard/keys",
    placeholder: "API key",
    entry: KeyEntry::AsPasted,
    // The standard fal.ai API key preset can read analytics. Request just one aggregate
    // count without running a model.
    // https://docs.fal.ai/platform-apis/v1/models/analytics
    validation: KeyValidation::GetEndpoint {
        url: "https://api.fal.ai/v1/models/analytics?endpoint_id=fal-ai%2Fflux%2Fdev&limit=1&expand=summary,request_count",
        extra_headers: &[],
    },
    categories: MEDIA,
    serves: &[],
    org_id_header: None,
    account_id_prompt: None,
}, ApiKeyProvider {
    key: "replicate",
    fusiform_provider_id: Some("replicate"),
    auth: Some(BEARER_AUTH),
    hosts: &["api.replicate.com"],
    hosts_doc: "https://replicate.com/docs/reference/http#authentication",
    invalid_key: None,
    default_provider_ids: &["replicate"],
    display_name: "Replicate",
    default_id: "apikey:replicate",
    dashboard_url: "https://replicate.com/account/api-tokens",
    placeholder: "r8_...",
    entry: KeyEntry::AsPasted,
    validation: KeyValidation::GetEndpoint {
        url: "https://api.replicate.com/v1/account",
        extra_headers: &[],
    },
    categories: MEDIA,
    serves: &[],
    org_id_header: None,
    account_id_prompt: None,
}];

/// GitHub's form for a new fine-grained token, with the name, description and permissions
/// already filled in. This is the only list of requested permissions in the vault. GitHub
/// adds read access to metadata by itself. Without `expires_in`, GitHub ends the token after
/// 30 days, and issue and pull request notices would stop without a visible reason.
/// Keep the address on one line: `scripts/endpoint-hosts.py` skips addresses with line breaks.
/// Parameter names: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens
const GITHUB_NEW_TOKEN_URL: &str = "https://github.com/settings/personal-access-tokens/new?name=CortexKit&description=Read-only+access+for+CortexKit&issues=read&pull_requests=read&contents=read&actions=read&expires_in=365";

// The MCP endpoints are regional too: https://docs.pagerduty.com/ai-automation/advance/pagerduty-mcp-server
// The Token token= authorization prefix is supplied by the connector, not the vault.
pub(super) const CONNECTORS: &[ApiKeyProvider] = &[ApiKeyProvider {
    key: "pagerduty",
    fusiform_provider_id: None,
    auth: None,
    hosts: &["api.eu.pagerduty.com", "api.pagerduty.com", "mcp.eu.pagerduty.com", "mcp.pagerduty.com"],
    hosts_doc: "https://docs.pagerduty.com/get-started/service-regions",
    invalid_key: None,
    default_provider_ids: &[],
    display_name: "PagerDuty",
    default_id: "apikey:pagerduty",
    dashboard_url: "https://support.pagerduty.com/main/docs/api-access-keys",
    placeholder: "My Profile > User Settings > Create API User Token",
    entry: KeyEntry::AsPasted,
    validation: KeyValidation::Unvalidated {
        reason: "PagerDuty keys belong to US or EU regions, so a single-region check can reject a valid key",
    },
    categories: &[CredentialCategory::Connector],
    serves: &[],
    org_id_header: None,
    account_id_prompt: None,
}, ApiKeyProvider {
    key: "github",
    fusiform_provider_id: None,
    auth: Some(BEARER_AUTH),
    hosts: &["api.github.com"],
    hosts_doc: "https://docs.github.com/en/rest/using-the-rest-api/getting-started-with-the-rest-api",
    invalid_key: None,
    default_provider_ids: &[],
    display_name: "GitHub",
    default_id: "apikey:github",
    dashboard_url: GITHUB_NEW_TOKEN_URL,
    placeholder: "Choose the repositories, then click Generate token",
    entry: KeyEntry::AsPasted,
    validation: KeyValidation::GithubUser {
        url: "https://api.github.com/user",
    },
    categories: &[CredentialCategory::Connector],
    serves: &[],
    org_id_header: None,
    account_id_prompt: None,
}];
