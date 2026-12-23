//! Sign-ins whose provider forbids using the plan in other companies' apps.
//!
//! The person decides, so every app and `ck auth` show the same text before a new
//! sign-in. The wording has one home, here, and reaches the apps in `login.providers`.

use serde::Serialize;

/// The provider's own rules, linked below the warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderRules {
    pub title: &'static str,
    pub url: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SignInWarning {
    pub text: &'static str,
    pub rules: ProviderRules,
    /// The default id of the API-key entry that "Use an API key instead" opens. It can
    /// belong to another provider name: Antigravity's models take Google's key.
    pub instead: &'static str,
}

/// Whether `ck auth` shows these warnings and stops offering Gemini CLI's sign-in.
///
/// Off until the product decision to turn it on. `login.providers` carries the warnings
/// either way, and each app keeps its own switch. Turning it on brings back the question,
/// so let `ck auth login` accept `--sign-in-anyway`, put it on the help page and in the
/// runbook, and enable the tests ignored for this switch.
pub const PLAN_RULES_SHOWN: bool = false;

const SIGN_IN_WARNINGS: &[(&str, SignInWarning)] = &[
    (
        "oauth:anthropic",
        SignInWarning {
            text: "Anthropic doesn't allow using a Claude plan in other companies' apps, and it can block your Claude account without notice. This also counts for reading your usage limits. With an API key you're on the safe side.",
            rules: ProviderRules {
                title: "Anthropic's rules",
                url: "https://code.claude.com/docs/en/legal-and-compliance",
            },
            instead: "apikey:anthropic",
        },
    ),
    (
        "antigravity:google",
        SignInWarning {
            text: "Google doesn't allow using an Antigravity plan in other companies' apps, and it can take Antigravity away from your account. This also counts for reading your usage limits. With an API key you're on the safe side.",
            rules: ProviderRules {
                title: "Google's rules",
                url: "https://antigravity.google/terms/",
            },
            instead: "apikey:google",
        },
    ),
];

/// Whether lists offer a new sign-in with the login entry `default_id`.
///
/// Google forbids Gemini CLI's sign-in in other programs and can close the whole Google
/// account, and nothing here needs it: Gemini works with an API key. Logins that exist
/// keep refreshing, and a person can still sign in to them again.
pub fn new_sign_in_offered(default_id: &str) -> bool {
    !PLAN_RULES_SHOWN || default_id != "oauth:google"
}

/// The warning to show before a new sign-in with the login entry `default_id`.
pub fn sign_in_warning(default_id: &str) -> Option<&'static SignInWarning> {
    SIGN_IN_WARNINGS
        .iter()
        .find(|(id, _)| *id == default_id)
        .map(|(_, warning)| warning)
}

/// The warning for a login id, labelled or not (`oauth:anthropic:work`).
pub fn sign_in_warning_for_id(id: &str) -> Option<&'static SignInWarning> {
    SIGN_IN_WARNINGS
        .iter()
        .find(|(default_id, _)| crate::oauth_login::login_id_is_valid(default_id, id))
        .map(|(_, warning)| warning)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{API_KEY_PROVIDERS, LOGIN_PROVIDERS};

    #[test]
    fn every_warning_belongs_to_a_login_and_names_an_api_key_entry() {
        for (id, warning) in SIGN_IN_WARNINGS {
            assert!(
                LOGIN_PROVIDERS.iter().any(|row| row.default_id == *id),
                "{id} is no login entry"
            );
            assert!(
                API_KEY_PROVIDERS
                    .iter()
                    .any(|row| row.default_id == warning.instead),
                "{} is no API-key entry",
                warning.instead
            );
            assert!(warning.rules.url.starts_with("https://"));
            assert_eq!(sign_in_warning_for_id(&format!("{id}:work")), Some(warning));
            assert_eq!(sign_in_warning_for_id(warning.instead), None);
            // The apps show the text as one paragraph.
            assert!(!warning.text.contains('\n') && warning.text.len() <= 400);
        }
    }
}
