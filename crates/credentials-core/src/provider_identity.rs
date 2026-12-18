//! Non-secret person identity projected from provider tokens.
//!
//! Claim decoding lives in `claustrum-providers`; this module adds the vault's
//! credential id to diagnostics and applies the same stored-identity fallback as
//! account identity. No claim value or token is logged.

use crate::oauth_login::ChatgptPersonIdError;
use crate::record::VaultRecord;

/// Extract a person id from the token being served, with one credential-scoped WARN
/// when contradictory ChatGPT claims make the person unknowable.
pub fn person_id_for_adapter(
    credential_id: &str,
    adapter: &str,
    access_token: &str,
) -> Result<Option<String>, ChatgptPersonIdError> {
    let result = crate::oauth_login::person_id_for_adapter(adapter, access_token);
    if result.is_err() {
        tracing::warn!(
            target: "claustrum.identity",
            credential_id = %credential_id,
            "inconsistent ChatGPT person identity claims; omitting person_id"
        );
    }
    result
}

/// Project the person belonging to this exact record. Claude keeps its established
/// sealed identity rule. ChatGPT reads the current access token first, falling back
/// to login-time identity only when that token establishes no person; contradictory
/// claims suppress both the live and stored values rather than guessing.
pub fn person_id_for_record(credential_id: &str, record: &VaultRecord) -> Option<String> {
    if record.is_claude_login() {
        if record.identity.has_claude_org_identity() {
            return record.identity.person_id.clone();
        }
        return None;
    }
    if record.refresh_adapter.as_deref() != Some("openai") {
        return None;
    }
    let Some(oauth) = record.oauth.as_ref() else {
        return record.identity.person_id.clone();
    };
    match person_id_for_adapter(credential_id, "openai", oauth.access_token.expose()) {
        Ok(Some(person)) => Some(person),
        Ok(None) => record.identity.person_id.clone(),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Logs {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.target() == "claustrum.identity"
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::Id {
            tracing::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::Id, _: &tracing::Id) {}
        fn enter(&self, _: &tracing::Id) {}
        fn exit(&self, _: &tracing::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("{} {event:?}", event.metadata().level()));
        }
    }

    fn jwt(auth: serde_json::Value) -> String {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::json!({"https://api.openai.com/auth": auth}).to_string());
        format!("e30.{payload}.sig")
    }

    #[test]
    fn each_inconsistent_claim_guard_logs_one_warn_without_claim_values() {
        for (auth, expected, sentinels) in [
            (
                serde_json::json!({
                    "chatgpt_user_id": "synthetic-person-a",
                    "user_id": "synthetic-person-b",
                    "chatgpt_account_id": "synthetic-workspace"
                }),
                ChatgptPersonIdError::UserIdsDiffer,
                ["synthetic-person-a", "synthetic-person-b"],
            ),
            (
                serde_json::json!({
                    "chatgpt_user_id": "synthetic-person-c",
                    "chatgpt_account_id": "synthetic-workspace",
                    "chatgpt_account_user_id": "synthetic-person-c__other-workspace"
                }),
                ChatgptPersonIdError::AccountUserIdMismatch,
                ["synthetic-person-c", "synthetic-workspace"],
            ),
        ] {
            let logs = Logs::default();
            let token = jwt(auth);
            {
                let _capture = tracing::subscriber::set_default(logs.clone());
                assert_eq!(
                    person_id_for_adapter("chatgpt:openai:synthetic-log", "openai", &token),
                    Err(expected)
                );
            }
            let events = logs.0.lock().unwrap();
            assert_eq!(events.len(), 1, "one inconsistent token emits one WARN");
            assert!(events[0].starts_with("WARN "));
            assert!(events[0].contains("chatgpt:openai:synthetic-log"));
            assert!(!events[0].contains(&token));
            for sentinel in sentinels {
                assert!(!events[0].contains(sentinel), "claim value reached a log");
            }
        }
    }

    #[test]
    fn inconsistent_chatgpt_claims_never_fall_back_to_a_stored_person() {
        let token = jwt(serde_json::json!({
            "chatgpt_user_id": "synthetic-live-person",
            "chatgpt_account_id": "synthetic-workspace",
            "chatgpt_account_user_id": "synthetic-other-person__synthetic-workspace"
        }));
        let record = VaultRecord::new_oauth(
            "test",
            "openai",
            crate::oauth::OAuthCredential {
                access_token: token.clone().into(),
                refresh_token: "synthetic-refresh".to_string().into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                scopes: Vec::new(),
            },
            token.into_bytes(),
        )
        .with_identity(crate::record::RecordIdentity {
            account_id: Some("synthetic-workspace".into()),
            person_id: Some("synthetic-stored-person".into()),
            ..Default::default()
        });
        assert_eq!(person_id_for_record("chatgpt:openai", &record), None);
        assert_eq!(
            crate::oauth_login::account_id_for_adapter(
                "openai",
                record.oauth.unwrap().access_token.expose()
            )
            .as_deref(),
            Some("synthetic-workspace")
        );
    }
}
