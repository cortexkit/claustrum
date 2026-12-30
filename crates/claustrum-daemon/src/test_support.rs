/// A transport that cannot reach the network, preventing test fixtures from silently
/// acquiring live provider behavior if an adapter is added later.
pub(crate) struct NoHttp;

#[async_trait::async_trait]
impl credentials_core::refresh_adapters::HttpTransport for NoHttp {
    async fn post(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<
        credentials_core::refresh_adapters::HttpResponse,
        credentials_core::refresh_adapters::RefreshError,
    > {
        Err(credentials_core::refresh_adapters::RefreshError::Transport(
            "credentials-module tests do not make network calls".into(),
        ))
    }

    async fn get(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
    ) -> Result<
        credentials_core::refresh_adapters::HttpResponse,
        credentials_core::refresh_adapters::RefreshError,
    > {
        Err(credentials_core::refresh_adapters::RefreshError::Transport(
            "credentials-module tests do not make network calls".into(),
        ))
    }
}

/// Runs a sample recording on its own thread with a 16 MiB stack.
///
/// A recording drives dozens of handlers from one async function, and in debug
/// builds its poll frames outgrow the default 2 MiB test thread on Windows. The
/// panic of a failed check is passed on unchanged.
pub(crate) fn run_recording<F, Fut>(recording: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let thread = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("recording runtime")
                .block_on(recording())
        })
        .expect("recording thread");
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

/// Encode the synthetic phone sender's additional authenticated data independently of the vault parser.
pub(crate) fn key_deposit_aad(params: &serde_json::Value) -> String {
    let aad = [
        "connect_ref",
        "deposit_id",
        "label",
        "member_id",
        "provider",
    ]
    .into_iter()
    .filter_map(|key| params.get(key).map(|value| format!("\"{key}\":{value}")))
    .collect::<Vec<_>>()
    .join(",");
    format!("{{{aad}}}")
}

/// Keep already published secret.list vectors on the wire shape of their own version.
/// Check the live revision before projecting just that new member out of the samples.
pub(crate) fn project_legacy_secret_list(result: &mut serde_json::Value) {
    for row in result["secrets"].as_array_mut().expect("listed secrets") {
        let revision = row.as_object_mut().expect("secret row").remove("revision");
        assert!(
            revision
                .and_then(|number| number.as_u64())
                .is_some_and(|number| number > 0),
            "listed secret revision must be positive"
        );
    }
}
