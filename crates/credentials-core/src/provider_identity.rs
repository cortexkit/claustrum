//! Non-secret person identity projected from provider tokens.
//!
//! Claim decoding lives in `claustrum-providers`; this module adds the vault's
//! credential id to diagnostics and applies the same stored-identity fallback as
//! account identity. No claim value or token is logged.

use crate::oauth_login::ChatgptPersonIdError;
use crate::record::VaultRecord;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Remember the highest version warned for each credential. One entry per credential
/// gives process-lifetime deduplication without retaining every historical version;
/// eviction could otherwise let an older credential version repeat its warning.
fn should_warn_about_person(credential_id: &str, record_version: u64) -> bool {
    static WARNED: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    let warned = WARNED.get_or_init(|| Mutex::new(HashMap::new()));
    let mut warned = warned.lock().unwrap_or_else(|error| error.into_inner());
    if warned
        .get(credential_id)
        .is_some_and(|highest| record_version <= *highest)
    {
        return false;
    }
    warned.insert(credential_id.to_owned(), record_version);
    true
}

/// Extract a person id from the token being served, with one credential/version-scoped
/// WARN when contradictory ChatGPT claims make the person unknowable.
pub fn person_id_for_adapter(
    credential_id: &str,
    record_version: u64,
    adapter: &str,
    access_token: &str,
) -> Result<Option<String>, ChatgptPersonIdError> {
    let result = crate::oauth_login::person_id_for_adapter(adapter, access_token);
    if result.is_err() && should_warn_about_person(credential_id, record_version) {
        tracing::warn!(
            target: "claustrum.identity",
            credential_id = %credential_id,
            "inconsistent ChatGPT person identity claims; omitting person_id"
        );
    }
    result
}

/// The person id a reply row may carry, for every provider and every row shape.
///
/// Consumers decode `person_id` with the bounded ASCII provider-id rule and refuse the
/// whole row when the value fails it, so one empty or malformed stored person would
/// drop a credential from their roster. The member's contract is "absent means not
/// known yet": a value that fails the rule (an empty string included) becomes `None`
/// here, and the row omits the member. Every projection that puts `person_id` on a
/// reply row passes its value through this function.
pub fn wire_person_id(person_id: Option<String>) -> Option<String> {
    person_id.filter(|person| crate::record::is_valid_org_id(person))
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
    match person_id_for_adapter(
        credential_id,
        record.record_version,
        "openai",
        oauth.access_token.expose(),
    ) {
        Ok(Some(person)) => Some(person),
        Ok(None) => record.identity.person_id.clone(),
        Err(_) => None,
    }
}

/// The identity a home vault offers its shared login copies: the stored identity, with
/// a ChatGPT login's person id projected exactly as this vault's own listing projects
/// it, so a copy names the same person the home's listing shows.
pub fn shared_login_identity(
    credential_id: &str,
    record: &VaultRecord,
) -> crate::record::RecordIdentity {
    let mut identity = record.identity.clone();
    if record.refresh_adapter.as_deref() == Some("openai") {
        identity.person_id = person_id_for_record(credential_id, record);
    }
    identity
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
        for (index, (auth, expected, sentinels)) in [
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
        ]
        .into_iter()
        .enumerate()
        {
            let logs = Logs::default();
            let token = jwt(auth);
            {
                let _capture = tracing::subscriber::set_default(logs.clone());
                assert_eq!(
                    person_id_for_adapter(
                        "chatgpt:openai:synthetic-log",
                        index as u64 + 1,
                        "openai",
                        &token,
                    ),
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
    fn person_warning_is_deduped_per_credential_and_record_version() {
        let token = jwt(serde_json::json!({
            "chatgpt_user_id": "synthetic/person",
            "chatgpt_account_id": "synthetic-workspace"
        }));
        let mut record = VaultRecord::new_oauth(
            "test",
            "openai",
            crate::oauth::OAuthCredential {
                access_token: token.into(),
                refresh_token: "synthetic-refresh".to_string().into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                service_resource: None,
                scopes: Vec::new(),
            },
            b"synthetic-access".to_vec(),
        );
        record.record_version = 71;
        let id = "chatgpt:openai:dedup-synthetic";
        let logs = Logs::default();
        {
            let _capture = tracing::subscriber::set_default(logs.clone());
            assert_eq!(person_id_for_record(id, &record), None);
            assert_eq!(logs.0.lock().unwrap().len(), 1);
            assert_eq!(person_id_for_record(id, &record), None);
            assert_eq!(
                logs.0.lock().unwrap().len(),
                1,
                "reading the same version again must not repeat the WARN"
            );
            record.record_version = 72;
            assert_eq!(person_id_for_record(id, &record), None);
            assert_eq!(logs.0.lock().unwrap().len(), 2);
            record.record_version = 71;
            assert_eq!(person_id_for_record(id, &record), None);
        }
        let events = logs.0.lock().unwrap();
        assert_eq!(events.len(), 2, "a new record version permits one new WARN");
        assert!(events
            .iter()
            .all(|event| event.starts_with("WARN ") && event.contains(id)));
        assert!(events
            .iter()
            .all(|event| !event.contains("synthetic/person")));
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
                service_resource: None,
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
