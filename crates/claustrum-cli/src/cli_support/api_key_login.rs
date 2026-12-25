#[cfg(test)]
use credentials_core::catalog::AuthScheme;
pub use credentials_core::catalog::{ApiKeyProvider, KeyValidation, API_KEY_PROVIDERS};
use credentials_core::refresh_adapters::HttpTransport;

pub use super::login_shared::{check_account_id, ValidationOutcome};

/// The store's own refusal for a zero-byte non-OAuth payload (`seal_record` seals no
/// empty payload). The pre-network empty-key refusals reuse this exact refusal so an
/// empty key reads the same before any request as it would had the store sealed it.
pub fn empty_payload_refusal() -> super::StoreOpError {
    super::StoreOpError::Encode("non-OAuth credential payload must not be empty".into())
}

/// The whole login-time check for `row`: the account id first, then the key probe.
///
/// The account-id check runs before the probe so that a malformed account id is
/// refused locally and no request carrying the token is ever sent to a URL built
/// from it.
pub async fn check_login_key(
    transport: &dyn HttpTransport,
    row: &ApiKeyProvider,
    key: &str,
    account_id: Option<&str>,
) -> Result<ValidationOutcome, String> {
    check_account_id(row, account_id)?;
    // An empty key would otherwise be sent to the provider's online check and only
    // fail there. Refuse it first with the store's own zero-byte refusal, before any
    // request carrying it is made.
    if key.trim().is_empty() {
        return Err(empty_payload_refusal().to_string());
    }
    Ok(validate_key(transport, row, key, account_id).await)
}

pub const NO_FREE_CHECK_MESSAGE: &str =
    "This provider has no free check; the key is checked when first used.";

/// Check a key with the row's probe. `account_id` is the non-secret account the key
/// acts on, for rows with an `account_id_prompt`; every other row passes `None`.
pub async fn validate_key(
    transport: &dyn HttpTransport,
    row: &ApiKeyProvider,
    key: &str,
    account_id: Option<&str>,
) -> ValidationOutcome {
    // Before the test bypass below, so that a key with no probe is never reported as
    // "valid" even in a test build: that would be a claim about a check that cannot run.
    if let KeyValidation::Unvalidated { reason } = &row.validation {
        return ValidationOutcome::Unchecked(reason);
    }
    // Test-only escape hatch, compiled OUT of release builds.
    //
    // The CLI integration test drives a real `login --provider zai` end to end and has
    // no provider to talk to, so it needs validation to return without a network call.
    // But an env var that turns a REFUSAL into a stored credential must not exist in an
    // operator's binary: on the shipped path an Invalid result is the only outcome that
    // stops a bad key being stored, and this would skip it while printing "API key is
    // valid." -- a validation claim for a check that never ran.
    //
    // Gated on debug_assertions rather than a cargo feature deliberately. The property
    // wanted is exactly "absent from the release binary", and release builds are the
    // thing shipped and signed; a feature gate would instead have to be remembered at
    // every build site, and forgetting it is silent. Verified by asserting the env-var
    // string is absent from `cargo build --release` output.
    #[cfg(debug_assertions)]
    if std::env::var("CORTEXKIT_TEST_BYPASS_VALIDATION").is_ok() {
        return ValidationOutcome::Valid;
    }
    super::login_shared::probe_api_key(transport, row, key, account_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use credentials_core::credential_id::parse_credential_id;
    use credentials_core::refresh_adapters::HttpResponse;
    use credentials_core::refresh_adapters::RefreshError;
    use credentials_core::AuthDescriptor;

    fn probe_row(validation: KeyValidation) -> ApiKeyProvider {
        let mut row = API_KEY_PROVIDERS[0];
        row.auth = Some(AuthDescriptor {
            header: if matches!(validation, KeyValidation::AnthropicMessages { .. }) {
                "x-api-key"
            } else {
                "authorization"
            },
            scheme: if matches!(validation, KeyValidation::AnthropicMessages { .. }) {
                AuthScheme::Raw
            } else {
                AuthScheme::Bearer
            },
        });
        row.validation = validation;
        row.invalid_key = None;
        row
    }

    #[derive(Debug, Clone)]
    pub struct RecordedRequest {
        pub url: String,
        pub headers: Vec<(String, String)>,
        pub content_type: String,
        pub body: Vec<u8>,
    }

    pub struct FixtureTransport {
        responses: std::sync::Mutex<std::collections::VecDeque<Result<HttpResponse, RefreshError>>>,
        requests: std::sync::Mutex<Vec<RecordedRequest>>,
    }

    impl FixtureTransport {
        pub fn new(responses: Vec<Result<HttpResponse, RefreshError>>) -> Self {
            Self {
                responses: std::sync::Mutex::new(responses.into_iter().collect()),
                requests: std::sync::Mutex::new(Vec::new()),
            }
        }

        pub fn ok(status: u16, body: impl Into<Vec<u8>>) -> Self {
            Self::new(vec![Ok(HttpResponse {
                status,
                body: body.into(),
            })])
        }

        pub fn requests(&self) -> Vec<RecordedRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl HttpTransport for FixtureTransport {
        async fn post(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            content_type: &str,
            body: Vec<u8>,
        ) -> Result<HttpResponse, RefreshError> {
            self.requests.lock().unwrap().push(RecordedRequest {
                url: url.to_string(),
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                content_type: content_type.to_string(),
                body,
            });
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("no response queued")
        }

        async fn get(
            &self,
            url: &str,
            headers: &[(&str, &str)],
        ) -> Result<HttpResponse, RefreshError> {
            self.requests.lock().unwrap().push(RecordedRequest {
                url: url.to_string(),
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                content_type: "".to_string(),
                body: Vec::new(),
            });
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("no response queued")
        }
    }

    #[test]
    fn test_table_sanity() {
        for provider in API_KEY_PROVIDERS {
            let parsed = parse_credential_id(provider.default_id);
            assert_eq!(
                parsed.method,
                Some(credentials_core::credential_id::AuthMethod::ApiKey),
                "provider {} default_id {} must parse to apikey method",
                provider.key,
                provider.default_id
            );
            assert!(
                !provider.dashboard_url.is_empty(),
                "dashboard_url must not be empty"
            );
            assert!(
                !provider.placeholder.is_empty(),
                "placeholder must not be empty"
            );
        }
    }

    #[tokio::test]
    async fn every_check_variant_sends_exact_headers_from_the_row_descriptor() {
        let mut variants = std::collections::BTreeSet::new();
        for original in API_KEY_PROVIDERS {
            if matches!(original.validation, KeyValidation::Unvalidated { .. }) {
                let transport = FixtureTransport::new(Vec::new());
                assert!(matches!(
                    validate_key(&transport, original, "fixture-key", None).await,
                    ValidationOutcome::Unchecked(_)
                ));
                assert!(transport.requests().is_empty(), "{}", original.key);
                variants.insert("unvalidated");
                continue;
            }
            for (scheme, value) in [
                (AuthScheme::Raw, "fixture-key"),
                (AuthScheme::Bearer, "Bearer fixture-key"),
                (AuthScheme::Key, "Key fixture-key"),
            ] {
                let mut row = *original;
                row.auth = Some(AuthDescriptor {
                    header: "x-fixture-key",
                    scheme,
                });
                let mut expected = vec![("x-fixture-key", value)];
                let variant = match row.validation {
                    KeyValidation::OpenAiChat { .. } => "openai",
                    KeyValidation::AnthropicMessages { .. } => {
                        expected.push(("anthropic-version", "2023-06-01"));
                        "anthropic"
                    }
                    KeyValidation::AwsApiKeyGet { .. } => {
                        expected.extend([("TokenType", "API_KEY"), ("Accept", "application/json")]);
                        "aws"
                    }
                    KeyValidation::FirecrawlCreditUsage { .. } => "firecrawl",
                    KeyValidation::TinyFishWallet { .. } => "tinyfish",
                    KeyValidation::GithubUser { .. } => {
                        expected.extend([
                            ("Accept", "application/vnd.github+json"),
                            ("X-GitHub-Api-Version", "2026-03-10"),
                            ("User-Agent", "cortexkit-claustrum"),
                        ]);
                        "github"
                    }
                    KeyValidation::GetEndpoint { .. } => {
                        // A check's non-key headers must survive a different key descriptor.
                        row.validation = KeyValidation::GetEndpoint {
                            url: "https://api.example.com/models",
                            extra_headers: &[("x-check-mode", "fixture")],
                        };
                        expected.push(("x-check-mode", "fixture"));
                        "get"
                    }
                    KeyValidation::CloudflareWorkersAiModels { .. } => "cloudflare",
                    KeyValidation::PostForInvalidKey { .. } => "post-for-invalid-key",
                    KeyValidation::Unvalidated { .. } => unreachable!(),
                };
                variants.insert(variant);
                let transport = FixtureTransport::ok(200, "{}");
                let expected_outcome =
                    if matches!(row.validation, KeyValidation::PostForInvalidKey { .. }) {
                        ValidationOutcome::Warning("probe did not verify key (status 200)".into())
                    } else {
                        ValidationOutcome::Valid
                    };
                assert_eq!(
                    validate_key(&transport, &row, "fixture-key", Some(CLOUDFLARE_ACCOUNT)).await,
                    expected_outcome,
                    "{}",
                    row.key
                );
                let requests = transport.requests();
                assert_eq!(requests.len(), 1, "{}", row.key);
                assert_eq!(
                    requests[0].headers,
                    expected
                        .into_iter()
                        .map(|(name, value)| (name.to_string(), value.to_string()))
                        .collect::<Vec<_>>(),
                    "{}",
                    row.key
                );
            }
        }
        assert_eq!(
            variants,
            [
                "openai",
                "anthropic",
                "aws",
                "firecrawl",
                "tinyfish",
                "github",
                "get",
                "cloudflare",
                "post-for-invalid-key",
                "unvalidated"
            ]
            .into_iter()
            .collect()
        );
    }

    #[tokio::test]
    async fn voyage_login_posts_an_unknown_model_and_refuses_only_the_exact_invalid_key_reply() {
        let row = credentials_core::catalog::api_key_provider("voyage").unwrap();
        let invalid_key = r#"{"detail":"Provided API key is invalid."}"#;
        for (status, body, rejected) in [
            (401, invalid_key, true),
            (
                401,
                r#"{"detail":"Could not authorize this request"}"#,
                false,
            ),
            (401, "not JSON", false),
            (400, r#"{"detail":"Unknown model"}"#, false),
            (403, invalid_key, false),
            (429, "{}", false),
            (200, "{}", false),
        ] {
            let transport = FixtureTransport::ok(status, body);
            let outcome = validate_key(&transport, row, "fixture-key", None).await;
            if rejected {
                assert!(matches!(outcome, ValidationOutcome::Invalid(_)));
            } else {
                assert!(
                    matches!(outcome, ValidationOutcome::Warning(_)),
                    "status {status}"
                );
            }
            let requests = transport.requests();
            assert_eq!(requests.len(), 1);
            let request = &requests[0];
            assert_eq!(request.url, "https://api.voyageai.com/v1/embeddings");
            assert_eq!(request.content_type, "application/json");
            assert_eq!(
                request.headers,
                [("authorization".to_owned(), "Bearer fixture-key".to_owned())]
            );
            assert_eq!(
                request.body,
                br#"{"input":["x"],"model":"ckcred-no-such-model"}"#
            );
        }
    }

    #[tokio::test]
    async fn every_anthropic_messages_row_keeps_the_version_header() {
        let mut checked = 0;
        for row in API_KEY_PROVIDERS
            .iter()
            .filter(|row| matches!(row.validation, KeyValidation::AnthropicMessages { .. }))
        {
            let transport = FixtureTransport::ok(200, "{}");
            assert_eq!(
                validate_key(&transport, row, "fixture-key", None).await,
                ValidationOutcome::Valid
            );
            assert_eq!(
                transport.requests()[0].headers,
                vec![
                    ("x-api-key".to_string(), "fixture-key".to_string()),
                    ("anthropic-version".to_string(), "2023-06-01".to_string()),
                ],
                "{}",
                row.key
            );
            checked += 1;
        }
        assert!(checked > 0);
    }

    #[tokio::test]
    async fn a_checked_row_without_auth_sends_no_request_and_warns() {
        let mut row = API_KEY_PROVIDERS[0];
        row.auth = None;
        let transport = FixtureTransport::new(Vec::new());
        assert_eq!(
            validate_key(&transport, &row, "fixture-key", None).await,
            ValidationOutcome::Warning("key check has no auth descriptor".to_string())
        );
        assert!(transport.requests().is_empty());
    }

    #[tokio::test]
    async fn firecrawl_credit_usage_classifies_only_the_documented_invalid_token() {
        let provider = API_KEY_PROVIDERS
            .iter()
            .find(|provider| provider.key == "firecrawl")
            .unwrap();
        let transport =
            FixtureTransport::ok(200, r#"{"success":true,"data":{"remainingCredits":1}}"#);
        assert_eq!(
            validate_key(&transport, provider, "fc_fixture", None).await,
            ValidationOutcome::Valid
        );
        assert_eq!(
            transport.requests()[0].url,
            "https://api.firecrawl.dev/v2/team/credit-usage"
        );
        assert_eq!(
            transport.requests()[0].headers,
            vec![("authorization".to_string(), "Bearer fc_fixture".to_string())]
        );

        for (status, body, expected) in [
            (
                401,
                r#"{"success":false,"error":"Unauthorized: Invalid token"}"#,
                ValidationOutcome::Invalid("unauthorized (status 401)".to_string()),
            ),
            (
                401,
                r#"{"success":false,"error":"Unauthorized"}"#,
                ValidationOutcome::Warning("unexpected status 401".to_string()),
            ),
            (
                403,
                r#"{"success":false,"error":"Unauthorized: Invalid token"}"#,
                ValidationOutcome::Warning("unexpected status 403".to_string()),
            ),
        ] {
            let transport = FixtureTransport::ok(status, body);
            assert_eq!(
                validate_key(&transport, provider, "fc_fixture", None).await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn tinyfish_wallet_classifies_only_the_documented_invalid_api_key() {
        let provider = API_KEY_PROVIDERS
            .iter()
            .find(|provider| provider.key == "tinyfish")
            .unwrap();
        let transport = FixtureTransport::ok(200, r#"{"balance":0}"#);
        assert_eq!(
            validate_key(&transport, provider, "tf_fixture", None).await,
            ValidationOutcome::Valid
        );
        assert_eq!(
            transport.requests()[0].url,
            "https://api.tinyfish.ai/v1/wallet"
        );
        assert_eq!(
            transport.requests()[0].headers,
            vec![("x-api-key".to_string(), "tf_fixture".to_string())]
        );

        for (status, body, expected) in [
            (
                401,
                r#"{"error":{"code":"INVALID_API_KEY","message":"Invalid or expired API key"}}"#,
                ValidationOutcome::Invalid("unauthorized (status 401)".to_string()),
            ),
            (
                401,
                r#"{"error":{"code":"MISSING_API_KEY","message":"Missing API key"}}"#,
                ValidationOutcome::Warning("unexpected status 401".to_string()),
            ),
            (
                403,
                r#"{"error":{"code":"INVALID_API_KEY"}}"#,
                ValidationOutcome::Warning("unexpected status 403".to_string()),
            ),
        ] {
            let transport = FixtureTransport::ok(status, body);
            assert_eq!(
                validate_key(&transport, provider, "tf_fixture", None).await,
                expected
            );
        }
    }

    /// Runs the GitHub check over real HTTP against a local server standing in for
    /// api.github.com. With `Some(status)` the server sends that reply. With `None` it
    /// reads the request and never answers. Returns the request and the check's result.
    async fn github_check_against_stand_in(
        key: &'static str,
        reply: Option<u16>,
    ) -> (String, ValidationOutcome) {
        use credentials_core::http::{ReqwestTransport, REQUEST_TIMEOUT};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::sync::oneshot;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut row = *credentials_core::catalog::api_key_provider("github").unwrap();
        row.validation = KeyValidation::GithubUser {
            url: Box::leak(
                format!("http://{}/user", listener.local_addr().unwrap()).into_boxed_str(),
            ),
        };
        let (request_tx, request_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(stream.read_line(&mut request).await.unwrap(), 0);
            }
            request_tx.send(request).unwrap();
            match reply {
                Some(status) => {
                    // The body repeats the key, so a check that copied GitHub's reply into
                    // its result would leak the key.
                    let body = format!(r#"{{"message":"{key}"}}"#);
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                }
                None => std::future::pending().await,
            }
        });
        let transport = ReqwestTransport::new().unwrap();
        let check = tokio::spawn(async move { validate_key(&transport, &row, key, None).await });
        let request = request_rx.await.unwrap();
        if reply.is_none() {
            // The request has arrived, so moving the clock past the limit ends the wait
            // for a reply rather than the connection attempt.
            tokio::time::pause();
            tokio::time::advance(REQUEST_TIMEOUT + std::time::Duration::from_secs(1)).await;
        }
        let outcome = check.await.unwrap();
        server.abort();
        (request, outcome)
    }

    #[tokio::test]
    async fn github_check_refuses_only_a_401_and_never_repeats_the_key() {
        const KEY: &str = "github_pat_inert_fixture";
        for status in [200, 401, 403, 500] {
            let (request, outcome) = github_check_against_stand_in(KEY, Some(status)).await;
            let expected = match status {
                200 => ValidationOutcome::Valid,
                401 => ValidationOutcome::Invalid("unauthorized (status 401)".into()),
                _ => ValidationOutcome::Warning(format!("unexpected status {status}")),
            };
            assert!(outcome == expected, "status {status}: {outcome:?}");
            assert!(request.starts_with("GET /user HTTP/1.1\r\n"));
            let header = |name: &str| {
                request
                    .lines()
                    .filter_map(|line| line.split_once(": "))
                    .filter(|(found, _)| found.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value)
                    .collect::<Vec<_>>()
            };
            assert!(header("authorization") == [format!("Bearer {KEY}")]);
            assert_eq!(header("accept"), ["application/vnd.github+json"]);
            assert_eq!(header("x-github-api-version"), ["2026-03-10"]);
            assert_eq!(header("user-agent"), ["cortexkit-claustrum"]);
        }
    }

    #[tokio::test]
    async fn github_check_that_times_out_keeps_the_key_and_never_repeats_it() {
        const KEY: &str = "github_pat_inert_fixture";
        let (_, outcome) = github_check_against_stand_in(KEY, None).await;
        let ValidationOutcome::Warning(message) = &outcome else {
            panic!("a timeout says nothing about the key: {outcome:?}");
        };
        assert!(message.starts_with("transport error: "));
        assert!(!message.contains(KEY));
        assert!(!format!("{outcome:?}").contains(KEY));
    }

    #[tokio::test]
    async fn aws_api_key_get_pins_request_shape() {
        let provider = API_KEY_PROVIDERS.iter().find(|p| p.key == "kiro").unwrap();
        let transport = FixtureTransport::ok(200, r#"{"models":[{"modelId":"test"}]}"#);
        assert_eq!(
            validate_key(&transport, provider, "ksk_test_fixture", None).await,
            ValidationOutcome::Valid
        );
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].url,
            "https://q.us-east-1.amazonaws.com/ListAvailableModels?origin=AI_EDITOR"
        );
        assert_eq!(
            reqs[0].headers,
            vec![
                (
                    "authorization".to_string(),
                    "Bearer ksk_test_fixture".to_string()
                ),
                ("TokenType".to_string(), "API_KEY".to_string()),
                ("Accept".to_string(), "application/json".to_string()),
            ]
        );
        assert!(reqs[0].body.is_empty());
        assert!(reqs[0].content_type.is_empty());
    }

    #[tokio::test]
    async fn aws_api_key_get_classifies_observed_auth_refusal() {
        let validation = probe_row(KeyValidation::AwsApiKeyGet {
            url: "https://q.us-east-1.amazonaws.com/ListAvailableModels?origin=AI_EDITOR",
        });
        for status in [200, 299, 400, 401, 403, 429, 500] {
            let transport = FixtureTransport::ok(
                status,
                r#"{"message":"The bearer token included in the request is invalid.","reason":null}"#,
            );
            let outcome = validate_key(&transport, &validation, "ksk_test_fixture", None).await;
            match status {
                200 | 299 => assert_eq!(outcome, ValidationOutcome::Valid),
                403 => assert!(matches!(outcome, ValidationOutcome::Invalid(_))),
                _ => assert!(
                    matches!(outcome, ValidationOutcome::Warning(_)),
                    "status {status}"
                ),
            }
        }
        let transport = FixtureTransport::new(vec![Err(RefreshError::Transport(
            "network down".to_string(),
        ))]);
        assert!(matches!(
            validate_key(&transport, &validation, "ksk_test_fixture", None).await,
            ValidationOutcome::Warning(_)
        ));
        // A 403 that is not the invalid-bearer refusal says nothing about the key, so
        // it must not refuse the login.
        let transport = FixtureTransport::ok(
            403,
            r#"{"message":"User is not authorized to access this resource","reason":null}"#,
        );
        assert!(matches!(
            validate_key(&transport, &validation, "ksk_test_fixture", None).await,
            ValidationOutcome::Warning(_)
        ));
    }

    #[tokio::test]
    async fn test_validation_openai_chat() {
        let validation = probe_row(KeyValidation::OpenAiChat {
            base_url: "https://api.openai.com/v1",
            model: "gpt-4",
        });

        // 1. Valid response (200)
        let transport = FixtureTransport::ok(200, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert_eq!(outcome, ValidationOutcome::Valid);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "https://api.openai.com/v1/chat/completions");
        assert_eq!(reqs[0].content_type, "application/json");
        assert_eq!(
            reqs[0].headers,
            vec![("authorization".to_string(), "Bearer test-key".to_string())]
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body["model"], "gpt-4");
        assert_eq!(body["max_tokens"], 1);

        // A body error does not prove that authentication was checked.
        let transport = FixtureTransport::ok(400, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));

        // 3. Invalid response (401)
        let transport = FixtureTransport::ok(401, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Invalid(_)));

        // 4. A 403 doesn't show that the key is wrong
        let transport = FixtureTransport::ok(403, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));

        // 5. Warning response (500)
        let transport = FixtureTransport::ok(500, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));

        // 6. Warning response (transport error)
        let transport = FixtureTransport::new(vec![Err(RefreshError::Transport(
            "network down".to_string(),
        ))]);
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));
    }

    /// The Anthropic API-key row probes GET /v1/models with Anthropic's own headers. A
    /// bearer header there would get 401 for a good key and refuse the login.
    #[tokio::test]
    async fn anthropic_api_key_row_probes_models_with_anthropic_headers() {
        let row = API_KEY_PROVIDERS
            .iter()
            .find(|p| p.default_id == "apikey:anthropic")
            .expect("an Anthropic API-key row exists");
        assert_eq!(row.key, "anthropic");

        let transport = FixtureTransport::ok(200, "{}");
        let outcome = validate_key(&transport, row, "sk-ant-test", None).await;
        assert_eq!(outcome, ValidationOutcome::Valid);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "https://api.anthropic.com/v1/models");
        assert_eq!(
            reqs[0].headers,
            vec![
                ("x-api-key".to_string(), "sk-ant-test".to_string()),
                ("anthropic-version".to_string(), "2023-06-01".to_string())
            ]
        );

        let transport = FixtureTransport::ok(401, invalid_key_reply(row));
        let outcome = validate_key(&transport, row, "sk-ant-test", None).await;
        assert!(matches!(outcome, ValidationOutcome::Invalid(_)));
    }

    #[tokio::test]
    async fn test_validation_anthropic_messages() {
        let validation = probe_row(KeyValidation::AnthropicMessages {
            base_url: "https://api.anthropic.com",
            model: "claude-3",
        });

        // 1. Valid response (200)
        let transport = FixtureTransport::ok(200, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert_eq!(outcome, ValidationOutcome::Valid);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "https://api.anthropic.com/v1/messages");
        assert_eq!(reqs[0].content_type, "application/json");
        assert_eq!(
            reqs[0].headers,
            vec![
                ("x-api-key".to_string(), "test-key".to_string()),
                ("anthropic-version".to_string(), "2023-06-01".to_string())
            ]
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body["model"], "claude-3");
        assert_eq!(body["max_tokens"], 1);

        // A body error does not prove that authentication was checked.
        let transport = FixtureTransport::ok(400, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));

        // 3. Invalid response (401)
        let transport = FixtureTransport::ok(401, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Invalid(_)));

        // 4. A 403 doesn't show that the key is wrong
        let transport = FixtureTransport::ok(403, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));

        // 5. Warning response (500)
        let transport = FixtureTransport::ok(500, "{}");
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));

        // 6. Warning response (transport error)
        let transport = FixtureTransport::new(vec![Err(RefreshError::Transport(
            "network down".to_string(),
        ))]);
        let outcome = validate_key(&transport, &validation, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));
    }

    #[tokio::test]
    async fn test_validation_get_endpoint() {
        // 1. Bearer scheme
        let validation_bearer = probe_row(KeyValidation::GetEndpoint {
            url: "https://api.example.com/user",
            extra_headers: &[],
        });
        let transport = FixtureTransport::ok(200, "{}");
        let outcome = validate_key(&transport, &validation_bearer, "test-key", None).await;
        assert_eq!(outcome, ValidationOutcome::Valid);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "https://api.example.com/user");
        assert_eq!(
            reqs[0].headers,
            vec![("authorization".to_string(), "Bearer test-key".to_string())]
        );

        // Raw Google key header.
        let mut validation_goog = validation_bearer;
        validation_goog.auth = Some(AuthDescriptor {
            header: "x-goog-api-key",
            scheme: AuthScheme::Raw,
        });
        let transport = FixtureTransport::ok(200, "{}");
        let outcome = validate_key(&transport, &validation_goog, "test-key", None).await;
        assert_eq!(outcome, ValidationOutcome::Valid);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "https://api.example.com/user");
        assert_eq!(
            reqs[0].headers,
            vec![("x-goog-api-key".to_string(), "test-key".to_string())]
        );

        let mut validation_brave = validation_bearer;
        validation_brave.auth = Some(AuthDescriptor {
            header: "x-subscription-token",
            scheme: AuthScheme::Raw,
        });
        let transport = FixtureTransport::ok(200, "{}");
        assert_eq!(
            validate_key(&transport, &validation_brave, "test-key", None).await,
            ValidationOutcome::Valid
        );
        assert_eq!(
            transport.requests()[0].headers,
            vec![("x-subscription-token".to_string(), "test-key".to_string())]
        );

        // 3. Invalid response (401)
        let transport = FixtureTransport::ok(401, "{}");
        let outcome = validate_key(&transport, &validation_bearer, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Invalid(_)));

        // 4. Warning response (500)
        let transport = FixtureTransport::ok(500, "{}");
        let outcome = validate_key(&transport, &validation_bearer, "test-key", None).await;
        assert!(matches!(outcome, ValidationOutcome::Warning(_)));
    }

    #[tokio::test]
    async fn get_endpoint_login_does_not_forward_key_to_redirect_host() {
        use credentials_core::http::ReqwestTransport;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::sync::oneshot;
        use tokio::time::{timeout, Duration};

        async fn read_headers(stream: &mut TcpStream) -> String {
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
            }
            request
        }

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        // The origin uses 127.0.0.1 and the redirect uses localhost, so the
        // hosts differ without needing a second loopback address on the machine.
        let target_host = "localhost";
        let target_url = format!(
            "http://{target_host}:{}/target",
            target.local_addr().unwrap().port()
        );
        assert_ne!(origin_address.ip().to_string(), target_host);
        let (finished_tx, finished_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let original_request = read_headers(&mut stream).await;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {target_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            drop(stream);

            // A followed redirect must finish here before validation can return.
            // Otherwise completion of validation ends the listener without a timed sleep.
            let target_accept_count = tokio::select! {
                accepted = target.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    let _ = read_headers(&mut stream).await;
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await.unwrap();
                    1
                }
                _ = finished_rx => 0,
            };
            (original_request, target_accept_count)
        });

        let url = Box::leak(format!("http://{origin_address}/check").into_boxed_str());
        let mut row = probe_row(KeyValidation::GetEndpoint {
            url,
            extra_headers: &[],
        });
        row.auth = Some(AuthDescriptor {
            header: "xi-api-key",
            scheme: AuthScheme::Raw,
        });
        let transport = ReqwestTransport::new().unwrap();
        let outcome = timeout(
            Duration::from_secs(5),
            validate_key(&transport, &row, "redirect-test-key", None),
        )
        .await
        .expect("login key check did not complete");
        let _ = finished_tx.send(());
        let (original_request, target_accept_count) = timeout(Duration::from_secs(5), server)
            .await
            .expect("stand-in server did not complete")
            .unwrap();

        assert!(original_request.starts_with("GET /check HTTP/1.1\r\n"));
        assert!(original_request
            .lines()
            .any(|line| line == "xi-api-key: redirect-test-key"));
        assert_eq!(
            target_accept_count, 0,
            "login key checks must not send a request to the redirect host"
        );
        assert_eq!(
            outcome,
            ValidationOutcome::Warning("unexpected status 302".to_string())
        );
    }

    const CLOUDFLARE_ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

    fn cloudflare_row() -> &'static ApiKeyProvider {
        API_KEY_PROVIDERS
            .iter()
            .find(|provider| provider.key == "cloudflare-workers-ai")
            .expect("Cloudflare Workers AI row")
    }

    /// Cloudflare's responses to the probe, recorded live with fake credentials. See the
    /// fixture's `about` for how each was captured.
    fn cloudflare_fixture(group: &str, case: &str) -> (u16, String) {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../credentials-module/tests/fixtures/cloudflare_workers_ai_probe.json"
        ))
        .unwrap();
        let case = &fixture[group][case];
        (
            case["status"].as_u64().unwrap() as u16,
            case["body"].as_str().unwrap().to_string(),
        )
    }

    #[tokio::test]
    async fn cloudflare_probe_sends_the_token_to_the_account_model_search() {
        let transport = FixtureTransport::ok(200, r#"{"success":true,"result":[]}"#);
        assert_eq!(
            check_login_key(
                &transport,
                cloudflare_row(),
                "cf-token",
                Some(CLOUDFLARE_ACCOUNT)
            )
            .await,
            Ok(ValidationOutcome::Valid)
        );
        let requests = transport.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].url,
            "https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/models/search?per_page=1"
        );
        assert_eq!(
            requests[0].headers,
            vec![("authorization".to_string(), "Bearer cf-token".to_string())]
        );
    }

    #[tokio::test]
    async fn cloudflare_probe_classifies_the_recorded_responses() {
        let token = "cf-secret-token-value";
        let run = |status: u16, body: String| async move {
            let transport = FixtureTransport::ok(status, body);
            validate_key(
                &transport,
                cloudflare_row(),
                token,
                Some(CLOUDFLARE_ACCOUNT),
            )
            .await
        };

        let (status, body) = cloudflare_fixture("recorded", "unknown_well_formed_token");
        let ValidationOutcome::Invalid(invalid) = run(status, body).await else {
            panic!("a 401 for an unknown token must refuse the login");
        };
        assert!(
            invalid.contains("rejected the API token (status 401, Cloudflare error code 10000)")
        );

        let (status, body) = cloudflare_fixture("recorded", "unparseable_token");
        let ValidationOutcome::Invalid(malformed) = run(status, body).await else {
            panic!("a 400/9106 for an unparseable token must refuse the login");
        };
        assert!(malformed.contains("malformed"), "{malformed}");

        let (status, body) = cloudflare_fixture(
            "documented",
            "token_without_workers_ai_permission_or_wrong_account",
        );
        let ValidationOutcome::Invalid(forbidden) = run(status, body).await else {
            panic!("a 403 must refuse the login");
        };
        assert!(forbidden.contains("Workers AI"), "{forbidden}");
        assert!(forbidden.contains("account id"), "{forbidden}");
        assert!(forbidden.contains(CLOUDFLARE_ACCOUNT), "{forbidden}");

        // A 400 that is not the auth-header refusal says nothing about the token.
        let other_400 = run(
            400,
            r#"{"success":false,"errors":[{"code":7003,"message":"Could not route"}]}"#.to_string(),
        )
        .await;
        assert_eq!(
            other_400,
            ValidationOutcome::Warning(
                "unexpected status 400, Cloudflare error code 7003".to_string()
            )
        );

        let server_error = run(500, "upstream failure".to_string()).await;
        assert_eq!(
            server_error,
            ValidationOutcome::Warning("unexpected status 500".to_string())
        );

        let transport = FixtureTransport::new(vec![Err(RefreshError::Transport(
            "network down".to_string(),
        ))]);
        let network = validate_key(
            &transport,
            cloudflare_row(),
            token,
            Some(CLOUDFLARE_ACCOUNT),
        )
        .await;
        assert!(
            matches!(network, ValidationOutcome::Warning(_)),
            "{network:?}"
        );

        for message in [invalid, malformed, forbidden] {
            assert!(
                !message.contains(token),
                "message echoes the token: {message}"
            );
        }
    }

    /// A malformed account id never reaches the network: the probe URL is built from it
    /// and carries the token, so it must be refused before any request is made.
    #[tokio::test]
    async fn a_malformed_cloudflare_account_id_is_refused_before_any_request() {
        for bad in [
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef",
            "0123456789abcdef0123456789abcdef/../../user",
            "",
        ] {
            // A success is queued so that, if the check ever let this id through, the
            // probe would answer "valid" and the failure below would name the accepted
            // id, rather than the transport panicking for want of a response.
            let transport = FixtureTransport::ok(200, r#"{"success":true,"result":[]}"#);
            let refused =
                check_login_key(&transport, cloudflare_row(), "cf-secret-token", Some(bad)).await;
            let Err(message) = refused else {
                panic!("accepted account id {bad:?}");
            };
            assert!(message.contains("32 lowercase hexadecimal"), "{message}");
            assert!(!message.contains("cf-secret-token"), "{message}");
            assert!(
                transport.requests().is_empty(),
                "a request was sent for {bad:?}"
            );
        }
        // No account id at all is refused the same way.
        let transport = FixtureTransport::new(Vec::new());
        assert!(check_login_key(&transport, cloudflare_row(), "t", None)
            .await
            .is_err());
        assert!(transport.requests().is_empty());
    }

    /// An account id on a row that never asks for one would be served to consumers as
    /// the account identity although nothing checked it, so it is refused.
    #[tokio::test]
    async fn an_account_id_is_refused_on_a_row_without_the_prompt() {
        let zai = API_KEY_PROVIDERS.iter().find(|p| p.key == "zai").unwrap();
        assert!(zai.account_id_prompt.is_none());
        let refusal = check_account_id(zai, Some(CLOUDFLARE_ACCOUNT)).unwrap_err();
        assert!(refusal.contains("--account-id does not apply"), "{refusal}");
        let transport = FixtureTransport::ok(200, "{}");
        assert!(
            check_login_key(&transport, zai, "t", Some(CLOUDFLARE_ACCOUNT))
                .await
                .is_err()
        );
        assert!(transport.requests().is_empty());
        assert_eq!(check_account_id(zai, None), Ok(()));
    }

    /// A provider with no usable probe must make no network call at all (a request to an
    /// endpoint that cannot judge the key could only refuse a valid one) and must come
    /// back as Unchecked, never Valid, so login does not print "API key is valid."
    #[tokio::test]
    async fn an_unvalidated_provider_is_reported_unchecked_without_a_request() {
        let validation = probe_row(KeyValidation::Unvalidated {
            reason: "no probe exists",
        });
        let transport = FixtureTransport::new(Vec::new());
        assert_eq!(
            validate_key(&transport, &validation, "test-key", None).await,
            ValidationOutcome::Unchecked("no probe exists")
        );
        assert!(transport.requests().is_empty());
    }

    #[tokio::test]
    async fn every_unvalidated_catalog_row_skips_the_login_request() {
        let mut checked = 0;
        for row in API_KEY_PROVIDERS {
            let KeyValidation::Unvalidated { reason } = &row.validation else {
                continue;
            };
            let transport = FixtureTransport::new(Vec::new());
            assert_eq!(
                check_login_key(&transport, row, "test-key", None).await,
                Ok(ValidationOutcome::Unchecked(reason)),
                "{}",
                row.key
            );
            assert!(transport.requests().is_empty(), "{}", row.key);
            checked += 1;
        }
        assert!(checked > 0);
    }

    #[tokio::test]
    async fn an_empty_or_whitespace_key_is_refused_before_any_request() {
        let row = credentials_core::catalog::api_key_provider("fal").unwrap();
        assert!(
            matches!(row.validation, KeyValidation::GetEndpoint { .. }),
            "the fal row must keep a probe, or this test proves nothing"
        );
        for key in ["", "   ", " \t\n "] {
            // A success is queued so that, if the check ever let this key through,
            // the probe would answer "valid" and the failure below would name the
            // accepted key, rather than the transport panicking for want of a response.
            let transport = FixtureTransport::ok(200, "{}");
            let refused = check_login_key(&transport, row, key, None).await;
            let Err(message) = refused else {
                panic!("accepted an empty key {key:?}");
            };
            // The early refusal reuses the store's own zero-byte refusal.
            assert_eq!(message, empty_payload_refusal().to_string(), "{key:?}");
            assert!(
                transport.requests().is_empty(),
                "a request was sent for {key:?}"
            );
        }
    }

    /// The body recorded for a made-up key at this provider.
    fn invalid_key_reply(row: &ApiKeyProvider) -> String {
        let evidence = row.invalid_key.expect("recorded evidence");
        let mut body = serde_json::json!({"message": "refused"});
        if let Some((code, pointer)) = evidence.error_code.zip(evidence.error_code_field) {
            body = pointer
                .split('/')
                .skip(1)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .fold(serde_json::json!(code), |value, name| {
                    match name.parse::<usize>() {
                        Ok(index) => {
                            let mut list = vec![serde_json::Value::Null; index];
                            list.push(value);
                            serde_json::Value::Array(list)
                        }
                        Err(_) => serde_json::json!({ name: value }),
                    }
                });
            assert_eq!(body.pointer(pointer).unwrap(), code, "{}", row.key);
        }
        body.to_string()
    }

    /// A key made with only some permissions is a good key, although the check that
    /// lists models or reads the account answers 401 or 403 for it.
    #[tokio::test]
    async fn only_the_recorded_wrong_key_reply_refuses_a_key() {
        let mut checked = 0;
        for row in API_KEY_PROVIDERS {
            let (Some(evidence), true) = (
                row.invalid_key,
                matches!(
                    row.validation,
                    KeyValidation::GetEndpoint { .. }
                        | KeyValidation::OpenAiChat { .. }
                        | KeyValidation::AnthropicMessages { .. }
                ),
            ) else {
                continue;
            };
            let transport = FixtureTransport::ok(evidence.status, invalid_key_reply(row));
            let outcome = validate_key(&transport, row, "test-key", None).await;
            assert!(
                matches!(outcome, ValidationOutcome::Invalid(_)),
                "{}: accepted the wrong-key reply",
                row.key
            );
            let mut others = vec![401, 403];
            if evidence.error_code.is_none() {
                // Nothing but the status tells a wrong key at this provider.
                others.retain(|status| *status != evidence.status);
            }
            for status in others {
                let transport = FixtureTransport::ok(status, r#"{"error":"missing_scope"}"#);
                let outcome = validate_key(&transport, row, "test-key", None).await;
                assert!(
                    matches!(outcome, ValidationOutcome::Warning(_)),
                    "{}: refused a {status} that doesn't call the key wrong",
                    row.key
                );
            }
            checked += 1;
        }
        assert!(checked > 0);
    }

    #[tokio::test]
    async fn only_successful_probes_verify_api_keys() {
        let probes = [
            KeyValidation::OpenAiChat {
                base_url: "https://api.example.com/v1",
                model: "test",
            },
            KeyValidation::AnthropicMessages {
                base_url: "https://api.example.com",
                model: "test",
            },
            KeyValidation::GetEndpoint {
                url: "https://api.example.com/models",
                extra_headers: &[],
            },
        ];
        for probe in probes {
            let row = probe_row(probe);
            for status in [200, 299, 302, 400, 401, 403, 404, 405, 407, 429, 500] {
                let transport = FixtureTransport::ok(status, "{}");
                let outcome = validate_key(&transport, &row, "test-key", None).await;
                match status {
                    200 | 299 => assert_eq!(outcome, ValidationOutcome::Valid),
                    401 => assert!(matches!(outcome, ValidationOutcome::Invalid(_))),
                    _ => assert!(
                        matches!(outcome, ValidationOutcome::Warning(_)),
                        "status {status}"
                    ),
                }
            }
        }
    }
}
