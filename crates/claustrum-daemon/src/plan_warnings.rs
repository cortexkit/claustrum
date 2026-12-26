//! Process-local diagnostics for provider subscription strings the vault cannot map.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use credentials_core::engine::UnmappedPlanObservation;

const PLAN_LOG_CHAR_CAP: usize = 64;

#[derive(Default)]
struct PlanWarnings {
    seen: HashSet<(String, String)>,
}

impl PlanWarnings {
    fn report(&mut self, observation: &UnmappedPlanObservation) {
        // Dedupe on the complete provider string, not the truncated display: two
        // different plan names may share the same first 64 escaped characters.
        if !self
            .seen
            .insert((observation.credential_id.clone(), observation.raw.clone()))
        {
            return;
        }
        let credential_id: String = observation.credential_id.escape_debug().take(128).collect();
        let raw = log_raw(&observation.raw);
        tracing::warn!(
            target: "claustrum.plan",
            credential_id = %credential_id,
            provider = observation.provider,
            raw = %raw,
            "provider reported a plan the vault cannot map"
        );
    }
}

fn log_raw(raw: &str) -> String {
    raw.escape_debug().take(PLAN_LOG_CHAR_CAP).collect()
}

pub(crate) fn report(observation: Option<&UnmappedPlanObservation>) {
    static WARNINGS: OnceLock<Mutex<PlanWarnings>> = OnceLock::new();
    if let Some(observation) = observation {
        WARNINGS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .report(observation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::test_support::log_capture::{CapturedLogs, LogLine};
    use std::sync::Arc;

    /// The captured lines, which are all warnings about plans.
    fn warned(capture: &CapturedLogs) -> Vec<LogLine> {
        let lines = capture.lines();
        for line in &lines {
            assert_eq!(line.level, tracing::Level::WARN);
            assert_eq!(line.target, "claustrum.plan");
        }
        lines
    }

    fn sorted(line: &LogLine) -> Vec<(&str, &str)> {
        let mut fields: Vec<_> = line
            .fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        fields.sort_unstable();
        fields
    }

    fn observation(id: &str, raw: &str) -> UnmappedPlanObservation {
        UnmappedPlanObservation {
            credential_id: id.into(),
            provider: "anthropic",
            raw: raw.into(),
        }
    }

    #[test]
    fn unmapped_plan_logs_nothing_the_second_time_but_logs_a_different_string() {
        let capture = CapturedLogs::new();
        let _subscriber = capture.on_this_thread();
        let mut warnings = PlanWarnings::default();
        let ultra = observation("oauth:anthropic:x", "default_claude_ultra");
        warnings.report(&ultra);
        assert_eq!(warned(&capture).len(), 1);
        warnings.report(&ultra);
        assert_eq!(
            warned(&capture).len(),
            1,
            "duplicate must log nothing"
        );
        warnings.report(&observation("oauth:anthropic:x", "default_claude_future"));
        assert_eq!(
            warned(&capture).len(),
            2,
            "a different string logs again"
        );
        warnings.report(&observation("oauth:anthropic:y", "default_claude_ultra"));
        let events = warned(&capture);
        assert_eq!(
            events.len(),
            3,
            "dedupe is per credential, not global per plan"
        );
        assert_eq!(
            sorted(&events[0]),
            [
                ("credential_id", "oauth:anthropic:x"),
                ("message", "provider reported a plan the vault cannot map"),
                ("provider", "anthropic"),
                ("raw", "default_claude_ultra"),
            ]
        );
    }

    #[tokio::test]
    async fn every_plan_a_refresh_cannot_map_is_warned_about_once() {
        use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
        use credentials_core::engine::RefreshEngine;
        use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
        use credentials_core::oauth::OAuthCredential;
        use credentials_core::plan_detection::tests::{jwt, xai_jwt, CHATGPT_UNMAPPED};
        use credentials_core::record::VaultRecord;
        use credentials_core::refresh_adapters::{
            fixture::FixtureTransport, openai::OpenAiAdapter, xai::XaiAdapter, HttpResponse,
        };
        use credentials_core::store::EncryptedStore;
        use credentials_core::test_support::open_ready_sqlite;
        use credentials_core::test_support::TestTempDir;

        let chatgpt = CHATGPT_UNMAPPED
            .iter()
            .map(|raw| ("openai", "chatgpt", (*raw).to_owned(), jwt(Some(raw))));
        let xai = [2_i64, 8, -1].into_iter().map(|number| {
            let token = xai_jwt(Some(serde_json::json!(number)));
            ("xai", "xai", number.to_string(), token)
        });
        let cases: Vec<_> = chatgpt.chain(xai).collect();
        let root = TestTempDir::new(format!("ck-plan-warnings-{}", std::process::id()));
        let raw = open_ready_sqlite(&StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&raw).unwrap();
        let key = MasterKey::from_bytes([59; MASTER_KEY_LEN]);
        let store = Arc::new(EncryptedStore::open(raw, key).unwrap());
        let http = Arc::new(FixtureTransport::new(
            cases
                .iter()
                .map(|(_, _, _, token)| {
                    Ok(HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&serde_json::json!({
                            "access_token": token,
                            "refresh_token": "fixture-refresh",
                            "expires_in": 3600,
                        }))
                        .unwrap(),
                    })
                })
                .collect(),
        ));
        let engine = RefreshEngine::new(
            Arc::clone(&store),
            vec![Arc::new(OpenAiAdapter::new()), Arc::new(XaiAdapter::new())],
            http,
        );
        let capture = CapturedLogs::new();
        let mut warnings = PlanWarnings::default();
        for (index, (adapter, provider, raw, _)) in cases.iter().enumerate() {
            let id = format!("oauth:plan-warning-{index}");
            store
                .create(
                    &id,
                    &VaultRecord::new_oauth(
                        "test",
                        *adapter,
                        OAuthCredential {
                            access_token: "fixture-access".to_owned().into(),
                            refresh_token: "fixture-refresh".to_owned().into(),
                            expires_at_ms: Some(1),
                            token_url: String::new(),
                            client_id: None,
                            client_secret: None,
                            service_resource: None,
                            scopes: Vec::new(),
                        },
                        b"fixture-access".to_vec(),
                    ),
                )
                .unwrap();
            let served = engine
                .get_with_refresh_status(&id, None, false)
                .await
                .unwrap();
            let observation = served.unmapped_plan.expect(raw);
            let _subscriber = capture.on_this_thread();
            warnings.report(&observation);
            warnings.report(&observation);
            let events = warned(&capture);
            assert_eq!(events.len(), index + 1, "{raw}");
            assert_eq!(events[index].field("raw"), *raw);
            assert_eq!(events[index].field("provider"), *provider);
            assert_eq!(events[index].field("credential_id"), id);
        }
    }

    #[test]
    fn unmapped_plan_logs_escaped_text_capped_at_64_characters() {
        assert_eq!(log_raw(&"a".repeat(64)), "a".repeat(64));
        assert_eq!(log_raw(&"a".repeat(65)), "a".repeat(64));
        assert_eq!(log_raw("ultra\n\r\t\0\\\""), "ultra\\n\\r\\t\\0\\\\\\\"");
        assert_eq!(log_raw(&"\n".repeat(64)), "\\n".repeat(32));
        let capture = CapturedLogs::new();
        let _subscriber = capture.on_this_thread();
        let mut warnings = PlanWarnings::default();
        let prefix = "a".repeat(64);
        warnings.report(&observation("oauth:anthropic:x\n", &format!("{prefix}b")));
        warnings.report(&observation("oauth:anthropic:x\n", &format!("{prefix}c")));
        let events = warned(&capture);
        assert_eq!(
            events.len(),
            2,
            "distinct strings with identical displays both log"
        );
        for event in events.iter() {
            assert_eq!(event.field("raw"), prefix);
            assert_eq!(event.field("credential_id"), "oauth:anthropic:x\\n");
        }
    }
}
