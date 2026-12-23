//! Provider observations, separate from the operator's pricing override.

use serde::Deserialize;

pub use claustrum_model::plan_detection::{
    access_token_plan, chatgpt_plan, xai_plan, DetectedPlan,
};

use crate::record::{ClaudeOrgIdentity, ClaudePersonMismatch, RecordIdentity};
use crate::refresh_adapters::{HttpTransport, RefreshError};

pub const PROFILE_URL: &str = "https://api.anthropic.com/api/oauth/profile";
pub const PROFILE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub fn anthropic_profile(body: &[u8]) -> Result<DetectedPlan, RefreshError> {
    Ok(decode_anthropic_profile(body)?.plan)
}

pub struct AnthropicProfile {
    pub plan: DetectedPlan,
    person: Option<String>,
    org: Option<String>,
}

/// Profile diagnostics carry neither transport details nor provider text.
#[derive(Debug)]
pub enum AnthropicProfileError {
    Network,
    Timeout,
    Refused(u16),
    Malformed,
}

impl AnthropicProfileError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Network => "profile network request failed",
            Self::Timeout => "profile timed out",
            Self::Refused(_) => "profile refused",
            Self::Malformed => "invalid profile",
        }
    }

    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Refused(status) => Some(*status),
            _ => None,
        }
    }
}

impl AnthropicProfile {
    pub fn identity_for(
        &self,
        stored: &RecordIdentity,
    ) -> Result<Option<ClaudeOrgIdentity>, ClaudePersonMismatch> {
        let Some(person) = self.person.as_deref() else {
            return Ok(None);
        };
        if !stored.matches_claude_person(person) {
            return Err(ClaudePersonMismatch);
        }
        Ok(self
            .org
            .as_deref()
            .and_then(|org| ClaudeOrgIdentity::from_uuids(person, org)))
    }
}

fn decode_anthropic_profile(body: &[u8]) -> Result<AnthropicProfile, RefreshError> {
    #[derive(Deserialize)]
    struct Profile {
        organization: Organization,
        account: Option<Account>,
    }
    #[derive(Deserialize)]
    struct Account {
        uuid: Option<String>,
    }
    #[derive(Deserialize)]
    struct Organization {
        uuid: Option<String>,
        #[serde(default)]
        rate_limit_tier: Option<String>,
        #[serde(default)]
        organization_type: Option<String>,
    }
    let profile: Profile =
        serde_json::from_slice(body).map_err(|_| RefreshError::Decode("invalid profile".into()))?;
    let org = profile.organization;
    // A company organisation has its own seat price, but its rate limit can equal a
    // personal plan's: a Team organisation can report `default_claude_max_5x`. For these
    // two the organisation type therefore decides, and is the value kept for diagnosis.
    // `claude_team` alone does not say which Team seat it is, so it gets no tier.
    let (raw, tier) = match org.organization_type.as_deref() {
        Some("claude_enterprise") => (org.organization_type, Some("enterprise")),
        Some("claude_team") => (org.organization_type, None),
        organization_type => {
            let tier = match (org.rate_limit_tier.as_deref(), organization_type) {
                (Some("default_claude_max_20x"), _) => Some("max_20x"),
                (Some("default_claude_max_5x"), _) => Some("max_5x"),
                (Some("default_claude_pro"), _) | (None, Some("claude_pro")) => Some("pro"),
                _ => None,
            };
            (org.rate_limit_tier.or(org.organization_type), tier)
        }
    };
    Ok(AnthropicProfile {
        plan: DetectedPlan::observed(raw, tier),
        person: profile.account.and_then(|account| account.uuid),
        org: org.uuid,
    })
}

/// The profile request has its own timeout, separate from the token endpoint's, so a slow
/// profile service can only lose the plan reading, never delay a token.
pub async fn fetch_anthropic_plan(
    http: &dyn HttpTransport,
    access_token: &str,
) -> Result<DetectedPlan, RefreshError> {
    fetch_anthropic_profile(http, access_token)
        .await
        .map(|profile| profile.plan)
        .map_err(|error| match error {
            AnthropicProfileError::Refused(status) => {
                RefreshError::Status(status, error.reason().into())
            }
            AnthropicProfileError::Malformed => RefreshError::Decode(error.reason().into()),
            AnthropicProfileError::Network | AnthropicProfileError::Timeout => {
                RefreshError::Transport(error.reason().into())
            }
        })
}

pub async fn fetch_anthropic_profile(
    http: &dyn HttpTransport,
    access_token: &str,
) -> Result<AnthropicProfile, AnthropicProfileError> {
    tokio::time::timeout(PROFILE_TIMEOUT, async {
        let authorization = format!("Bearer {access_token}");
        let response = http
            .get(PROFILE_URL, &[("Authorization", &authorization)])
            .await
            .map_err(|_| AnthropicProfileError::Network)?;
        if response.status != 200 {
            return Err(AnthropicProfileError::Refused(response.status));
        }
        decode_anthropic_profile(&response.body).map_err(|_| AnthropicProfileError::Malformed)
    })
    .await
    .map_err(|_| AnthropicProfileError::Timeout)?
}

/// Ask Claude's profile endpoint for the plan before an interactive login stores its
/// record. The caller stores the tokens even when this returns an error.
pub async fn detect_login_plan(
    http: &dyn HttpTransport,
    record: &mut crate::record::VaultRecord,
) -> Result<(), RefreshError> {
    if record.refresh_adapter.as_deref() != Some("anthropic") {
        return Ok(());
    }
    // A record without OAuth material has no access token to ask with; it simply
    // gets no detected tier.
    let Some(oauth) = record.oauth.as_ref() else {
        return Ok(());
    };
    let plan = fetch_anthropic_plan(http, oauth.access_token.expose()).await?;
    record.detected_plan = Some(plan);
    Ok(())
}

/// Use the override whenever present, even if detection disagrees.
pub fn effective_plan(
    operator: Option<String>,
    detected: Option<&DetectedPlan>,
) -> (Option<String>, Option<String>) {
    if let Some(tier) = operator {
        (Some(tier), Some("operator".into()))
    } else if let Some(tier) = detected.and_then(|plan| plan.tier.clone()) {
        (Some(tier), Some("detected".into()))
    } else {
        (None, None)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "plan_detection_tests.rs"]
pub mod tests;
