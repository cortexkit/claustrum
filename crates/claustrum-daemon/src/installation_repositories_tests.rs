use super::*;
use crate::policy_token::OP_INSTALLATION_REPOSITORIES as OP;
use credentials_core::record::CredentialKind;
use credentials_core::refresh_adapters::github_app::ACCESS_TOKENS_URL_PREFIX;

const SAMPLE_APP: &str = "github_app:example-app";
const CLIENT_ID: &str = "example-app-client";
const TOKEN: &str = "synthetic-metadata-only-token";

type Upstream = Result<HttpResponse, RefreshError>;

fn upstream(status: u16, body: Value) -> Upstream {
    Ok(HttpResponse {
        status,
        body: serde_json::to_vec(&body).unwrap(),
    })
}

struct GithubListing {
    installation: Value,
    exchange_status: u16,
    expected_scope: Value,
    token_permissions: Value,
    exchange_count: AtomicUsize,
    listing_requests: AtomicUsize,
    pages: Mutex<VecDeque<Upstream>>,
    held_page: Mutex<Option<HeldPost>>,
}

impl GithubListing {
    fn new(selection: &str, responses: impl IntoIterator<Item = Upstream>) -> Self {
        Self {
            installation: json!([{
                "id":42, "client_id":CLIENT_ID, "app_slug":"example-app",
                "account":{"login":"example-org"}, "repository_selection":selection,
            }]),
            exchange_status: 201,
            expected_scope: json!({"permissions":{"metadata":"read"}}),
            token_permissions: json!({"metadata":"read"}),
            exchange_count: AtomicUsize::new(0),
            listing_requests: AtomicUsize::new(0),
            pages: Mutex::new(responses.into_iter().collect()),
            held_page: Mutex::new(None),
        }
    }

    fn install(self, rig: &Rig) -> Arc<Self> {
        let github = Arc::new(self);
        *rig.surface.policy_tokens.http.lock().unwrap() = Some(github.clone());
        github
    }
}

#[async_trait]
impl HttpTransport for GithubListing {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Upstream {
        if url == INSTALLATIONS_URL {
            return upstream(200, self.installation.clone());
        }
        let page = self.listing_requests.fetch_add(1, Ordering::SeqCst) + 1;
        let base = INSTALLATIONS_URL
            .strip_suffix("/app/installations")
            .unwrap();
        assert_eq!(
            url,
            format!("{base}/installation/repositories?per_page=100&page={page}")
        );
        assert!(headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("authorization")
                && value.strip_prefix("Bearer ") == Some(TOKEN)
        }));
        let held = self.held_page.lock().unwrap().take();
        if let Some((seen, release)) = held {
            seen.send(()).unwrap();
            release.await.unwrap();
        }
        self.pages
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected listing page")
    }

    async fn post(
        &self,
        url: &str,
        _: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Upstream {
        assert_eq!(url, format!("{ACCESS_TOKENS_URL_PREFIX}42/access_tokens"));
        assert_eq!(content_type, "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            self.expected_scope
        );
        self.exchange_count.fetch_add(1, Ordering::SeqCst);
        upstream(
            self.exchange_status,
            json!({
                "token":TOKEN, "expires_at":"2100-01-01T00:00:00Z",
                "permissions":self.token_permissions,
            }),
        )
    }
}

fn listing_params(id: &str) -> Value {
    json!({"credential_id":id})
}

fn listing_rig(granted: bool) -> Rig {
    let rig = Rig::new();
    rig.store
        .create(SAMPLE_APP, &app_record(Some(CLIENT_ID)))
        .unwrap();
    if granted {
        grant(&rig, "plexus", SAMPLE_APP, GrantOperation::PolicyToken);
    }
    rig
}

fn page(total: usize, repositories: Vec<Value>) -> Upstream {
    upstream(
        200,
        json!({"total_count":total,"repositories":repositories}),
    )
}

fn repo(name: &str, private: bool) -> Value {
    json!({"full_name":format!("example-org/{name}"),"private":private,"archived":false})
}

fn archived_repo(name: &str, private: bool) -> Value {
    let mut entry = repo(name, private);
    entry["archived"] = json!(true);
    entry
}

fn numbered_repos(range: std::ops::Range<usize>) -> Vec<Value> {
    range
        .map(|i| {
            let entry = if i % 3 == 0 { archived_repo } else { repo };
            entry(&format!("repo-{i:04}"), i % 2 == 0)
        })
        .collect()
}

fn listing(selection: &str, repositories: Vec<Value>) -> Value {
    json!({"repository_selection":selection,"total_count":repositories.len(),"repositories":repositories})
}

fn sample_first_uses(rig: &Rig) -> i64 {
    Connection::open(&rig.path).unwrap().query_row(
        "SELECT count(*) FROM auth_events WHERE credential_id=?1 AND principal_id='plexus' AND kind='scoped_first_use' AND detail='policy_token'",
        [SAMPLE_APP], |row| row.get(0),
    ).unwrap()
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_checks_installation_repositories_before_listing() {
    let mut rig = listing_rig(true);
    let change = |rig: &Rig, provenance: &str| {
        assert_eq!(Connection::open(&rig.path).unwrap().execute(
            "UPDATE read_grants SET provenance=?1 WHERE selector=?2 AND operation='policy_token'",
            rusqlite::params![provenance, SAMPLE_APP],
        ).unwrap(), 1);
    };
    change(&rig, "card");
    let github = GithubListing::new("all", [page(0, vec![])]).install(&rig);
    rig.store.grant_revoke_barrier().arm();
    let binding = rig
        .store
        .grant_revoke_barrier()
        .bind("box_listing")
        .unwrap();
    let audit = rig.store.audit_tip().unwrap();
    assert_eq!(
        rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
        refusal("grant_revocations_pending", "transient")
    );
    assert_eq!(github.exchange_count.load(Ordering::SeqCst), 0);
    assert_eq!(github.listing_requests.load(Ordering::SeqCst), 0);
    assert_eq!(sample_first_uses(&rig), 0);
    assert_eq!(rig.store.audit_tip().unwrap(), audit);

    rig.store.grant_revoke_barrier().drained(&binding);
    let expected = listing("all", vec![]);
    assert_eq!(
        rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
        expected
    );
    assert_eq!(sample_first_uses(&rig), 1);

    rig.store
        .grant_revoke_barrier()
        .bind("box_listing_second")
        .unwrap();
    change(&rig, "operator");
    GithubListing::new("all", [page(0, vec![])]).install(&rig);
    let start = tokio::time::Instant::now();
    assert_eq!(
        rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
        expected
    );
    assert_eq!(tokio::time::Instant::now(), start);
}

#[tokio::test]
async fn installation_repositories_accepts_1000_and_refuses_1001() {
    let mut rig = listing_rig(true);
    let github = GithubListing::new(
        "all",
        (0..10).map(|p| page(1000, numbered_repos(p * 100..(p + 1) * 100))),
    )
    .install(&rig);
    assert_eq!(
        rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
        listing("all", numbered_repos(0..1000))
    );
    assert_eq!(github.listing_requests.load(Ordering::SeqCst), 10);

    let github = GithubListing::new("all", [page(1001, numbered_repos(0..100))]).install(&rig);
    assert_eq!(
        rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
        refusal("too_many", "permanent")
    );
    assert_eq!(github.listing_requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn installation_repositories_page_accepts_100_and_refuses_101() {
    let mut rig = listing_rig(true);
    for (count, expected) in [
        (100, listing("selected", numbered_repos(0..100))),
        (101, refusal("listing_changed", "transient")),
    ] {
        let github =
            GithubListing::new("selected", [page(count, numbered_repos(0..count))]).install(&rig);
        assert_eq!(
            rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
            expected
        );
        assert_eq!(github.listing_requests.load(Ordering::SeqCst), 1);
    }
}

async fn assert_local_refusals(rig: &mut Rig, module: &str, listing: Value, token_code: &str) {
    let token_refusal = rig
        .call(module, OP_POLICY_TOKEN, params_with_action())
        .await;
    let mut token = if token_code == "grant_not_in_effect" {
        refusal(token_code, "permanent")
    } else {
        assert_eq!(listing["error"]["code"], token_code);
        listing.clone()
    };
    if token_code != "not_found" {
        token["error"]["mode"] = json!("grants");
    }
    assert_eq!(token_refusal, token);
    assert_eq!(rig.call(module, OP, listing_params(APP)).await, listing);
}

#[tokio::test]
async fn installation_repositories_and_policy_token_report_local_refusals() {
    let (mut rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::Read);
    grant(&rig, "other", APP, GrantOperation::PolicyToken);
    for module in ["plexus", "other"] {
        assert_local_refusals(
            &mut rig,
            module,
            refusal("not_found", "permanent"),
            "not_found",
        )
        .await;
    }
    for (state, code, class) in [
        ("needs_reauth", "needs_reauth", "auth_required"),
        ("retired", "needs_reauth", "auth_required"),
        ("corrupt", "corrupt", "permanent"),
    ] {
        rig.sql(&format!(
            "UPDATE credentials SET state='{state}' WHERE credential_id='{APP}'"
        ));
        // Token authorization requires an effective grant for an active App.
        // Repository discovery only requires the reserved caller's exact grant.
        assert_local_refusals(&mut rig, "aft", refusal(code, class), "grant_not_in_effect").await;
        assert_local_refusals(
            &mut rig,
            "plexus",
            refusal("not_found", "permanent"),
            "not_found",
        )
        .await;
    }
    rig.sql(&format!(
        "UPDATE credentials SET github_app_install_pending=1, state='active' WHERE credential_id='{APP}'"
    ));
    assert_local_refusals(
        &mut rig,
        "aft",
        refusal("not_installed", "permanent"),
        "not_installed",
    )
    .await;
    rig.sql(&format!(
        "DELETE FROM credentials WHERE credential_id='{APP}'"
    ));
    assert_local_refusals(
        &mut rig,
        "aft",
        refusal("not_installed", "permanent"),
        "grant_not_in_effect",
    )
    .await;
    rig.store
        .create(
            APP,
            &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"not-an-app".to_vec(), None),
        )
        .unwrap();
    assert_local_refusals(
        &mut rig,
        "aft",
        refusal("installation_unusable", "permanent"),
        "grant_not_in_effect",
    )
    .await;
    use_remote_home(&rig);
    assert_local_refusals(
        &mut rig,
        "aft",
        refusal("not_found", "permanent"),
        "not_found",
    )
    .await;
    github.counts(0, 0);
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn installation_repositories_matches_policy_token_mint_refusals_without_latching() {
    let (mut rig, _, _) = setup_grants().await;
    let captured: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
    for (status, expected, exchanges) in [
        (None, refusal("installation_unusable", "permanent"), 0),
        (Some(401), refusal("github_unavailable", "transient"), 1),
        (Some(404), refusal("github_unavailable", "transient"), 1),
        (Some(503), refusal("github_unavailable", "transient"), 1),
    ] {
        for (op, request) in [
            (OP_POLICY_TOKEN, params_with_action()),
            (OP, listing_params(APP)),
        ] {
            let mut github = GithubListing::new("selected", []);
            if let Some(status) = status {
                github.installation[0]["client_id"] = captured[0]["client_id"].clone();
                github.installation[0]["app_slug"] =
                    json!(APP.strip_prefix("github_app:").unwrap());
                github.installation[0]["account"]["login"] = json!("org");
                github.exchange_status = status;
            } else {
                github.installation = json!([]);
            }
            if op == OP_POLICY_TOKEN {
                github.expected_scope = json!({
                    "repositories":["r"],"permissions":{"issues":"write","pull_requests":"write"}
                });
            }
            let github = github.install(&rig);
            let mut expected = expected.clone();
            if op == OP_POLICY_TOKEN {
                expected["error"]["mode"] = json!("grants");
            }
            assert_eq!(rig.call("aft", op, request).await, expected);
            assert_eq!(github.exchange_count.load(Ordering::SeqCst), exchanges);
            let state: String = Connection::open(&rig.path)
                .unwrap()
                .query_row(
                    "SELECT state FROM credentials WHERE credential_id=?1",
                    [APP],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(state, "active");
        }
    }
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn installation_repositories_422_keeps_github_unavailable_without_scope_reason() {
    let (mut rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    github.exchange_faults.lock().unwrap().push_back((
        422,
        json!({"message":"Permission is not granted to the GitHub App"}),
    ));
    let reply = rig.call("plexus", OP, listing_params(APP)).await;
    assert_eq!(
        reply,
        json!({"error":{"code":"github_unavailable","class":"transient"}})
    );
    assert_eq!(
        serde_json::to_string(&reply).unwrap(),
        "{\"error\":{\"class\":\"transient\",\"code\":\"github_unavailable\"}}"
    );
    github.counts(1, 1);
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn installation_repositories_refuses_incomplete_changed_and_malformed_pages() {
    let mut rig = listing_rig(true);
    for (pages, expected) in [
        (
            vec![page(101, numbered_repos(0..100)), page(101, vec![])],
            refusal("listing_changed", "transient"),
        ),
        (
            vec![
                page(101, numbered_repos(0..100)),
                upstream(
                    200,
                    json!({
                        "total_count":101,"repository_selection":"all","repositories":[repo("last", true)]
                    }),
                ),
            ],
            refusal("listing_changed", "transient"),
        ),
        (
            vec![upstream(
                200,
                json!({
                    "total_count":1,"repository_selection":"unknown","repositories":[repo("one", false)]
                }),
            )],
            refusal("github_unavailable", "transient"),
        ),
        (
            vec![Err(RefreshError::Transport(
                "synthetic transport failure".into(),
            ))],
            refusal("github_unavailable", "transient"),
        ),
    ] {
        GithubListing::new("selected", pages).install(&rig);
        assert_eq!(
            rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
            expected
        );
    }
    let mut github = GithubListing::new("selected", []);
    github.token_permissions["contents"] = json!("write");
    github.install(&rig);
    assert_eq!(
        rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
        refusal("github_unavailable", "transient")
    );
    assert_eq!(sample_first_uses(&rig), 0);
}

#[tokio::test]
async fn installation_repositories_pass_on_whether_github_archived_each_one() {
    let mut rig = listing_rig(true);
    let mut entries = vec![
        json!({"full_name":"example-org/live","private":true,"archived":false}),
        json!({"full_name":"example-org/shelved","private":false,"archived":true}),
    ];
    GithubListing::new("selected", [page(2, entries.clone())]).install(&rig);
    let reply = rig.call("plexus", OP, listing_params(SAMPLE_APP)).await;
    assert_eq!(reply["repositories"], json!(entries));

    // A caller that skips archived repositories must not be handed a guess.
    for field in ["archived", "private"] {
        for unusable in [None, Some(Value::Null), Some(json!("true")), Some(json!(1))] {
            let shelved = entries[1].as_object_mut().unwrap();
            let kept = shelved.remove(field).unwrap();
            if let Some(value) = unusable {
                shelved.insert(field.into(), value);
            }
            GithubListing::new("selected", [page(2, entries.clone())]).install(&rig);
            assert_eq!(
                rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
                refusal("github_unavailable", "transient"),
                "{field} {}",
                entries[1]
            );
            entries[1][field] = kept;
        }
    }
}

#[tokio::test]
async fn installation_repositories_rechecks_the_grant_before_release() {
    let mut rig = listing_rig(true);
    let github = GithubListing::new("selected", [page(1, vec![repo("alpha", true)])]).install(&rig);
    let (seen, arrived) = oneshot::channel();
    let (release, held) = oneshot::channel();
    *github.held_page.lock().unwrap() = Some((seen, held));
    let revoked = async {
        signal(arrived).await;
        rig.store
            .revoke_read_grant_audited(
                "reserved",
                "plexus",
                SelectorKind::Exact,
                SAMPLE_APP,
                GrantOperation::PolicyToken,
                AuditCtx::admin(AuditOp::GrantRevoke),
            )
            .unwrap();
        release.send(()).unwrap();
    };
    tokio::join!(
        rig.request(caller("plexus"), OP, listing_params(SAMPLE_APP), 1, 1),
        revoked
    );
    assert_eq!(reply(&mut rig, 1).await, refusal("not_found", "permanent"));
    assert_eq!(sample_first_uses(&rig), 0);
}

fn changed_total_pages() -> [Upstream; 2] {
    [
        page(102, numbered_repos(0..100)),
        page(101, vec![repo("last", false)]),
    ]
}

#[tokio::test]
async fn installation_repositories_rejects_changed_total_even_when_final_count_matches() {
    let mut rig = listing_rig(true);
    let github = GithubListing::new("all", changed_total_pages()).install(&rig);
    assert_eq!(
        rig.call("plexus", OP, listing_params(SAMPLE_APP)).await,
        refusal("listing_changed", "transient")
    );
    assert_eq!(github.listing_requests.load(Ordering::SeqCst), 2);
    assert_eq!(sample_first_uses(&rig), 0);
}

#[tokio::test]
async fn installation_repositories_rejects_repeated_name_with_unchanged_total() {
    let mut rig = listing_rig(true);
    let repeated = json!({"full_name":"Example-Org/Repo-0000","private":true,"archived":true});
    let github = GithubListing::new(
        "all",
        [page(101, numbered_repos(0..100)), page(101, vec![repeated])],
    )
    .install(&rig);
    let result = rig.call("plexus", OP, listing_params(SAMPLE_APP)).await;
    assert_eq!(
        result.get("error"),
        Some(&json!({"code":"listing_changed","class":"transient"}))
    );
    assert!(result.get("repositories").is_none());
    assert_eq!(github.listing_requests.load(Ordering::SeqCst), 2);
    assert_eq!(sample_first_uses(&rig), 0);
}

#[tokio::test]
async fn installation_repositories_accepts_only_the_closed_request_shape() {
    let mut rig = listing_rig(true);
    let github = GithubListing::new("selected", []).install(&rig);
    for params in [
        json!({}),
        json!({"credential_id":null}),
        json!([SAMPLE_APP]),
        json!({"credential_id":SAMPLE_APP, "permissions":{"contents":"write"}}),
    ] {
        rig.request(caller("plexus"), OP, params, 1, 1).await;
        let response = frame(&mut rig).await;
        assert_eq!(response.header.ty, FrameType::Error);
        assert_eq!(body(&response)["code"], "invalid_params");
    }
    assert_eq!(github.exchange_count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn installation_repositories_pins_producer_samples() {
    let rig = listing_rig(true);
    let audit_before = rig.store.read_audit(None).unwrap().len();
    let selected = vec![archived_repo("alpha", true), repo("beta", false)];
    let mut first_page = numbered_repos(0..100);
    let mut all = first_page.clone();
    let last_page = vec![repo("last", false)];
    all.extend(last_page.clone());
    first_page[0]["id"] = json!(17);
    let cases = [
        (
            "selected",
            "plexus",
            "selected",
            vec![page(2, selected.clone())],
            listing("selected", selected),
        ),
        (
            "all-two-pages",
            "plexus",
            "all",
            vec![page(101, first_page), page(101, last_page)],
            listing("all", all),
        ),
        (
            "too-many",
            "plexus",
            "selected",
            vec![page(1001, numbered_repos(0..100))],
            refusal("too_many", "permanent"),
        ),
        (
            "listing-changed",
            "plexus",
            "all",
            Vec::from(changed_total_pages()),
            refusal("listing_changed", "transient"),
        ),
        (
            "no-grant",
            "aft",
            "selected",
            vec![],
            refusal("not_found", "permanent"),
        ),
        (
            "upstream-failure",
            "plexus",
            "selected",
            vec![upstream(
                503,
                json!({"message":"synthetic upstream failure"}),
            )],
            refusal("github_unavailable", "transient"),
        ),
    ];
    let mut rig = rig;
    let mut samples = Vec::new();
    for (name, module, selection, pages, expected) in cases {
        let page_count = pages.len();
        let github = GithubListing::new(selection, pages).install(&rig);
        let request = listing_params(SAMPLE_APP);
        rig.request(caller(module), OP, request.clone(), 1, 1).await;
        let response = frame(&mut rig).await;
        assert_eq!(response.header.ty, FrameType::Response);
        let response_body = body(&response);
        assert_eq!(response_body, json!({"result":expected}), "{name}");
        assert_eq!(
            github.listing_requests.load(Ordering::SeqCst),
            page_count,
            "{name}"
        );
        assert_eq!(
            github.exchange_count.load(Ordering::SeqCst),
            usize::from(module == "plexus"),
            "{name}"
        );
        samples.push(
            json!({"case":name,"request":{"method":OP,"params":request},"response":response_body}),
        );
    }
    assert_eq!(sample_first_uses(&rig), 1);
    assert_eq!(rig.store.read_audit(None).unwrap().len(), audit_before);
    pin_samples("installation-repositories-v1.1", &samples);
    pin_samples(
        "installation-repositories-v1",
        &as_published_before_archived(samples),
    );
}

/// The v1 samples are published, so they keep the reply shape they were recorded with.
fn as_published_before_archived(mut samples: Vec<Value>) -> Vec<Value> {
    for sample in &mut samples {
        let Some(entries) = sample
            .pointer_mut("/response/result/repositories")
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for entry in entries {
            let archived = entry.as_object_mut().unwrap().remove("archived");
            assert!(archived.is_some_and(|value| value.is_boolean()));
        }
    }
    samples
}

fn pin_samples(set: &str, samples: &[Value]) {
    use std::{fs, path::Path};
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures")
    .join(set);
    let bytes = format!("{}\n", serde_json::to_string_pretty(samples).unwrap());
    let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let sums = format!("{digest}  samples.json\n");
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        fs::write(dir.join("samples.json"), bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(fs::read_to_string(dir.join("samples.json")).unwrap(), bytes);
        assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    }
}
