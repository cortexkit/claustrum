use std::{
    cell::RefCell,
    io::{self, Read},
    net::TcpStream,
    rc::Rc,
    thread::JoinHandle,
    time::Instant,
};

use serde_json::{json, Value};

use super::super::{
    create_args, maintenance_slug, remaining_install_time, run_maintenance, run_retry_json,
    INSTALL_WAIT_LIMIT, JSON_INSTALL_WAIT_LIMIT,
};
use super::*;
use crate::login_listener::ManifestListener;

const AGENT: &str = "agent_0123456789abcdef";
const SLUG: &str = "mira-alfonso";
/// Texts that a line must never have: the callback, the check, the relay's address and
/// what the vault, GitHub or the relay said in their own words.
const PRIVATE: [&str; 7] = [
    "callback-code-canary",
    "00112233445566778899aabbccddeeff",
    "relay-slot-canary",
    "hooks.cortexkit.io",
    "state=",
    "raw-text-canary",
    "ck auth",
];

fn raw(code: &str) -> RouteCommit {
    RouteCommit::Refused(format!("{code}: raw-text-canary"))
}

fn ok(value: Value) -> RouteCommit {
    RouteCommit::Committed(value)
}

fn prepared(extra: Value) -> RouteCommit {
    let mut reply = json!({
        "status": "absent",
        "default_permissions": {"issues": "read"},
        "default_events": ["issues"],
    });
    reply
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    ok(reply)
}

fn slot() -> RouteCommit {
    ok(json!({
        "slot": "relay-slot-canary",
        "webhook_url": "https://hooks.cortexkit.io/v1/github/apps/relay-slot-canary/webhook",
    }))
}

fn completed(outcome: &str) -> RouteCommit {
    ok(json!({
        "outcome": outcome,
        "cause": "relay_unavailable",
        "slug": SLUG,
        "app_id": "321",
        "install_url": format!("https://github.com/apps/{SLUG}/installations/new"),
        "policy_token_granted": true,
        "ignored": "raw-text-canary",
    }))
}

fn installed(identity_error: Value) -> Option<RouteCommit> {
    Some(ok(
        json!({"status": "installed", "identity_error": identity_error}),
    ))
}

const PREPARE: &str = "admin.github_app_manifest_prepare";
const APPROVE: &str = "admin.github_app_create_approve";
const SLOT: &str = "admin.github_app_relay_slot_open";
const COMPLETE: &str = "admin.github_app_create_complete";

/// The vault's answers up to GitHub's page, for a Fonso without a bot.
fn until_github(extra: Value) -> Vec<(&'static str, RouteCommit)> {
    vec![
        (PREPARE, prepared(extra)),
        (
            APPROVE,
            ok(json!({"approval_id": "00112233445566778899aabbccddeeff"})),
        ),
        (SLOT, slot()),
    ]
}

fn new_app(completion: RouteCommit) -> Vec<(&'static str, RouteCommit)> {
    let mut replies = until_github(json!({}));
    replies.push((COMPLETE, completion));
    replies
}

fn resumed(status: &str) -> Vec<(&'static str, RouteCommit)> {
    vec![(PREPARE, ok(json!({"status": status, "slug": SLUG})))]
}

struct Case {
    name: &'static str,
    org: Option<&'static str>,
    continue_slug: Option<&'static str>,
    replies: Vec<(&'static str, RouteCommit)>,
    /// Answers about the installation. `None` stands for the end of the waiting time.
    polls: Vec<Option<RouteCommit>>,
    notices: Option<bool>,
    /// GitHub's callback brings back the state of another sign-in.
    wrong_state: bool,
    exit: u8,
}

impl Case {
    fn new(
        name: &'static str,
        replies: Vec<(&'static str, RouteCommit)>,
        polls: Vec<Option<RouteCommit>>,
        exit: u8,
    ) -> Self {
        Self {
            name,
            org: None,
            continue_slug: None,
            replies,
            polls,
            notices: Some(true),
            wrong_state: false,
            exit,
        }
    }

    fn args(&self) -> Vec<String> {
        let mut args = vec!["--agent", AGENT];
        args.extend(self.org.iter().flat_map(|org| ["--org", org]));
        args.extend(
            self.continue_slug
                .iter()
                .flat_map(|slug| ["--continue", slug]),
        );
        args.push("--json");
        args.into_iter().map(str::to_owned).collect()
    }
}

/// The program at the other end of stdout. It opens the create link when that line arrives.
#[derive(Clone, Default)]
struct Reader(Rc<RefCell<ReaderState>>);

#[derive(Default)]
struct ReaderState {
    unflushed: Vec<u8>,
    lines: Vec<String>,
    /// Refuse the line with this number, counted from 0.
    closes_at: Option<usize>,
    org: Option<&'static str>,
    wrong_state: bool,
    browser: Option<JoinHandle<()>>,
}

impl Write for Reader {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut state = self.0.borrow_mut();
        if state.closes_at == Some(state.lines.len()) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        state.unflushed.extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut state = self.0.borrow_mut();
        let text = String::from_utf8(std::mem::take(&mut state.unflushed)).unwrap();
        let line = text.strip_suffix('\n').expect("a whole line");
        assert!(!line.contains('\n'), "each line leaves by itself: {line}");
        let value: Value = serde_json::from_str(line).unwrap();
        if value["step"] == "create" {
            let (url, org, wrong_state) = (
                value["url"].as_str().unwrap().to_owned(),
                state.org,
                state.wrong_state,
            );
            state.browser = Some(std::thread::spawn(move || confirm(&url, org, wrong_state)));
        }
        state.lines.push(line.to_owned());
        Ok(())
    }
}

fn get(address: &str, path: &str) -> String {
    let mut socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(socket, "GET {path} HTTP/1.1\r\nHost: {address}\r\n\r\n").unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

fn confirm(start: &str, org: Option<&str>, wrong_state: bool) {
    let address = start
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/start")
        .unwrap();
    let page = get(address, "/start");
    assert_eq!(
        get(address, "/start"),
        page,
        "the app can open the page again"
    );
    let owner = org.map_or(String::new(), |org| format!("/organizations/{org}"));
    let state = page
        .split_once(&format!(
            "action=\"https://github.com{owner}/settings/apps/new?state="
        ))
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let state = if wrong_state { "other" } else { state };
    get(
        address,
        &format!("/auth/github-app/callback?code=callback-code-canary&state={state}"),
    );
}

struct Run {
    lines: Vec<String>,
    result: Result<(), CliError>,
    replies_left: usize,
    polls_left: usize,
}

fn run(case: Case, closes_at: Option<usize>) -> Run {
    let reader = Reader::default();
    {
        let mut state = reader.0.borrow_mut();
        state.closes_at = closes_at;
        state.org = case.org;
        state.wrong_state = case.wrong_state;
    }
    let args = create_args(&case.args()).unwrap();
    let mut replies = case.replies.into_iter();
    let mut polls = case.polls.into_iter();
    let result = run_create(
        &args,
        |op| {
            if let AdminOpBody::GitHubAppCreateComplete { code, .. } = &op {
                assert!(code == "callback-code-canary");
            }
            let (expected, reply) = replies.next().expect("one more request to the vault");
            assert_eq!(op.op_name(), expected);
            reply
        },
        |_| Ok("Mira".into()),
        |op, remaining| {
            assert_eq!(op.op_name(), "admin.github_app_install_check");
            assert!(remaining > INSTALL_WAIT_LIMIT && remaining <= JSON_INSTALL_WAIT_LIMIT);
            polls.next().expect("one more look at the installation")
        },
        || case.notices,
        reader.clone(),
    );
    let mut state = reader.0.borrow_mut();
    if let Some(browser) = state.browser.take() {
        browser.join().unwrap();
    }
    assert!(state.unflushed.is_empty());
    Run {
        lines: std::mem::take(&mut state.lines),
        result,
        replies_left: replies.len(),
        polls_left: polls.len(),
    }
}

fn cases() -> Vec<Case> {
    let done = || vec![installed(Value::Null)];
    let lost = |after: RouteCommit| {
        let mut replies = new_app(RouteCommit::Indeterminate("raw-text-canary".into()));
        replies.push((PREPARE, after));
        replies
    };
    let mut no_destination = until_github(json!({}));
    no_destination[2].1 = raw("relay_unavailable_for_account/permanent");
    no_destination.push((COMPLETE, completed("created")));
    let mut declined = until_github(json!({}));
    declined.truncate(1);
    declined.push((
        APPROVE,
        RouteCommit::Refused("approval_declined/permanent".into()),
    ));
    let mut slot_limit = until_github(json!({}));
    slot_limit[2].1 = raw("relay_slot_limit/permanent");
    let replacing = |old: &str| {
        let mut replies = until_github(json!({"replaces": old}));
        replies.push((COMPLETE, completed("created")));
        replies
    };
    vec![
        Case::new("personal-account", new_app(completed("created")), done(), 0),
        Case {
            org: Some("acme"),
            ..Case::new("organization", new_app(completed("created")), done(), 0)
        },
        Case::new("replaces-named-bot", replacing("fern-bot"), done(), 0),
        Case::new(
            "replaces-unnamed-bot",
            replacing("raw-text-canary \u{1b}[31m"),
            done(),
            0,
        ),
        Case {
            notices: Some(false),
            ..Case::new(
                "notices-not-connected",
                new_app(completed("created")),
                done(),
                0,
            )
        },
        Case {
            notices: None,
            ..Case::new("notices-unknown", new_app(completed("created")), done(), 0)
        },
        Case::new("no-destination", no_destination, done(), 0),
        Case::new("saved-not-installed", resumed("pending"), done(), 0),
        Case::new("saved-and-installed", resumed("installed"), done(), 0),
        Case::new(
            "refused-other-computer",
            vec![(PREPARE, raw("agent_held_elsewhere/permanent"))],
            vec![],
            1,
        ),
        Case::new("refused-check-declined", declined, vec![], 7),
        Case::new("refused-notices-full", slot_limit, vec![], 1),
        Case::new(
            "refused-vault-not-running",
            vec![(PREPARE, RouteCommit::NoLiveModule("raw-text-canary".into()))],
            vec![],
            1,
        ),
        Case::new(
            "refused-unlisted-reason",
            vec![(PREPARE, raw("raw-text-canary/permanent"))],
            vec![],
            1,
        ),
        Case {
            wrong_state: true,
            ..Case::new("create-not-finished", until_github(json!({})), vec![], 1)
        },
        Case::new(
            "code-refused",
            new_app(raw("github_app_code_invalid/permanent")),
            vec![],
            1,
        ),
        Case::new(
            "check-declined-after-github",
            new_app(RouteCommit::Refused("approval_declined/permanent".into())),
            vec![],
            7,
        ),
        Case::new(
            "creation-unknown",
            new_app(raw("github_app_conversion_unknown/permanent")),
            vec![],
            1,
        ),
        Case::new(
            "reply-lost-bot-saved",
            lost(ok(json!({"status": "pending", "slug": SLUG}))),
            vec![],
            5,
        ),
        Case::new(
            "reply-lost-bot-not-found",
            lost(prepared(json!({}))),
            vec![],
            5,
        ),
        Case::new(
            "bot-not-saved",
            new_app(completed("github_app_unsaved")),
            vec![],
            1,
        ),
        Case::new(
            "install-not-finished",
            new_app(completed("created")),
            vec![None],
            1,
        ),
        Case::new(
            "vault-restarting-during-install",
            resumed("pending"),
            vec![Some(RouteCommit::VaultRestarting("raw-text-canary".into()))],
            3,
        ),
        Case::new(
            "bot-removed-during-install",
            resumed("pending"),
            vec![Some(raw("not_found/permanent"))],
            1,
        ),
        Case::new(
            "identity-not-recorded",
            new_app(completed("created")),
            vec![installed(json!("github_identity_conflict"))],
            1,
        ),
        Case::new(
            "notices-not-registered",
            new_app(completed("relay_registration_failed")),
            done(),
            1,
        ),
    ]
}

/// The listener's port differs in each run. The samples always have this one.
fn with_sample_port(line: &str) -> String {
    match line.split_once("http://127.0.0.1:") {
        Some((before, rest)) => {
            let (_, after) = rest.split_once("/start").unwrap();
            format!("{before}http://127.0.0.1:49152/start{after}")
        }
        None => line.into(),
    }
}

/// One sample, with the lines exactly as they left the command.
fn sample(name: &str, args: &[String], exit: u8, lines: &[String]) -> String {
    let lines: Vec<_> = lines
        .iter()
        .map(|line| format!("      {}", with_sample_port(line)))
        .collect();
    format!(
        "  {{\n    \"case\": {},\n    \"args\": {},\n    \"exit\": {exit},\n    \"lines\": [\n{}\n    ]\n  }}",
        json!(name),
        json!(args),
        lines.join(",\n")
    )
}

#[test]
fn github_bot_create_json_v1_pins_the_lines_of_every_outcome() {
    let mut samples: Vec<_> = cases().into_iter().map(recorded_case).collect();
    let args = ["--agent", AGENT, "--json", "--no-relay"].map(str::to_owned);
    samples.push(recorded_invalid_case("refused-invalid-request", &args));
    pin_samples("github-bot-create-json-v1", &samples);
}

#[test]
fn github_bot_create_json_v1_1_pins_continue_outcomes() {
    let cases = [
        (
            SLUG,
            Case::new(
                "continue-pending",
                resumed("pending"),
                vec![installed(Value::Null)],
                0,
            ),
        ),
        (
            SLUG,
            Case::new(
                "continue-installed",
                resumed("installed"),
                vec![installed(Value::Null)],
                0,
            ),
        ),
        (
            SLUG,
            Case::new(
                "continue-missing",
                vec![(PREPARE, prepared(json!({})))],
                vec![],
                1,
            ),
        ),
        (
            "fern-bot",
            Case::new("continue-other-slug", resumed("pending"), vec![], 1),
        ),
    ];
    let mut samples: Vec<_> = cases
        .into_iter()
        .map(|(slug, mut case)| {
            case.continue_slug = Some(slug);
            recorded_case(case)
        })
        .collect();
    let args = [
        "--agent",
        AGENT,
        "--org",
        "acme",
        "--continue",
        SLUG,
        "--json",
    ]
    .map(str::to_owned);
    samples.push(recorded_invalid_case("continue-with-org", &args));
    pin_samples("github-bot-create-json-v1.1", &samples);
}

fn recorded_case(case: Case) -> String {
    let (name, args, exit) = (case.name, case.args(), case.exit);
    let run = run(case, None);
    assert_eq!((run.replies_left, run.polls_left), (0, 0), "{name}");
    match &run.result {
        Ok(()) => assert_eq!(exit, 0, "{name}"),
        // Nothing more is printed for this error, so stderr stays empty.
        Err(error) => assert!(
            matches!(error, CliError::Reported(code) if *code == ExitCode::from(exit)),
            "{name}: {error:?}"
        ),
    }
    let output = run.lines.join("\n");
    assert!(
        PRIVATE.iter().all(|text| !output.contains(text)),
        "{name}: {output}"
    );
    let last: Value = serde_json::from_str(run.lines.last().unwrap()).unwrap();
    assert_eq!(
        last["event"],
        if exit == 0 { "done" } else { "refused" },
        "{name}"
    );
    sample(name, &args, exit, &run.lines)
}

fn recorded_invalid_case(name: &str, args: &[String]) -> String {
    let reader = Reader::default();
    let error = create_args(args).err().unwrap();
    let error = refuse(reader.clone(), Refused::new("invalid_params", error));
    assert!(matches!(error, CliError::Reported(code) if code == ExitCode::FAILURE));
    let lines = &reader.0.borrow().lines;
    sample(name, args, 1, lines)
}

fn pin_samples(fixture: &str, recordings: &[String]) {
    use std::{fs, path::Path};
    let bytes = format!("[\n{}\n]\n", recordings.join(",\n"));
    let samples: Vec<Value> = serde_json::from_str(&bytes).unwrap();
    assert_eq!(samples.len(), recordings.len());
    // The examples publish the arguments as well as the command's output.
    for sample in &samples {
        assert_eq!(sample["args"][0], "--agent");
        assert_eq!(sample["args"][1], "agent_0123456789abcdef");
    }
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module/tests/fixtures"
    ))
    .join(fixture);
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

#[test]
fn every_refusal_code_is_in_the_samples_readme_and_its_sentence_names_no_command_or_link() {
    let readme = include_str!(
        "../../../credentials-module/tests/fixtures/github-bot-create-json-v1/README.md"
    );
    let retry_readme = include_str!(
        "../../../credentials-module/tests/fixtures/github-bot-relay-retry-json-v1/README.md"
    );
    for (code, sentence) in REFUSALS {
        let documentation =
            if matches!(*code, "github_app_no_relay" | "github_app_rotation_pending") {
                retry_readme
            } else {
                readme
            };
        assert!(documentation.contains(&format!("| `{code}` |")), "{code}");
        assert!(
            sentence.ends_with('.')
                && ["`", " ck ", "http", "--"]
                    .iter()
                    .all(|text| !sentence.contains(text)),
            "{sentence}"
        );
    }
}

#[test]
fn create_json_works_only_with_the_agent_and_optionally_org_or_continue() {
    let parse = |extra: &[&str]| {
        let args: Vec<String> = ["--agent", AGENT, "--json"]
            .iter()
            .chain(extra)
            .map(|arg| (*arg).to_owned())
            .collect();
        create_args(&args)
    };
    assert!(parse(&[]).unwrap().json);
    assert_eq!(
        parse(&["--org", "acme"]).unwrap().org.as_deref(),
        Some("acme")
    );
    assert_eq!(
        parse(&["--continue", SLUG])
            .unwrap()
            .continue_slug
            .as_deref(),
        Some(SLUG)
    );
    for refused in [
        &["--name", "other-name"][..],
        &["--no-relay"],
        &["--no-browser"],
        &["--browser", "open"],
        &["--browser", "copy"],
        &["--browser", "show"],
        &["--approve-on", "this"],
    ] {
        let error = parse(refused).err().expect("refused beside --json");
        assert_eq!(
            error.to_string(),
            "--json works only with --agent and optionally --org or --continue",
            "{refused:?}"
        );
    }
    let args = |json: &[&str]| {
        let args: Vec<_> = ["--agent", AGENT]
            .iter()
            .chain(json)
            .map(|arg| (*arg).to_owned())
            .collect();
        create_args(&args).unwrap()
    };
    assert_eq!(
        args(&["--no-browser"]).install_wait_limit(),
        INSTALL_WAIT_LIMIT
    );
    assert_eq!(
        args(&["--json"]).install_wait_limit(),
        JSON_INSTALL_WAIT_LIMIT
    );
}

#[test]
fn create_json_waits_for_the_installation_until_just_under_30_minutes() {
    let start = Instant::now();
    let deadline = start + JSON_INSTALL_WAIT_LIMIT;
    let left = |ms| remaining_install_time(deadline, start + Duration::from_millis(ms));
    assert_eq!(left(1_799_999), Some(Duration::from_millis(1)));
    assert_eq!(left(1_800_000), None);
}

/// Launchers may close stdin at once. That must not end the wait for the browser.
#[tokio::test(start_paused = true)]
async fn create_json_keeps_the_first_page_for_five_minutes_without_any_input() {
    let start = tokio::time::Instant::now();
    let listener = ManifestListener::bind().unwrap();
    let ended = listener
        .wait("", &json!({}), "expected", PastedLines::none())
        .await;
    assert!(ended.unwrap_err().contains("Timed out"));
    let waited = start.elapsed();
    assert!(
        waited >= Duration::from_secs(300) && waited < Duration::from_secs(301),
        "{waited:?}"
    );
}

#[test]
fn create_json_ends_at_the_first_line_that_nobody_reads() {
    // The lines: open create, created, open install, installed, done.
    for (closes_at, replies_left, polls_left) in
        [(0, 1, 1), (1, 0, 1), (2, 0, 1), (3, 0, 0), (4, 0, 0)]
    {
        let case = Case::new(
            "personal-account",
            new_app(completed("created")),
            vec![installed(Value::Null)],
            1,
        );
        let run = run(case, Some(closes_at));
        assert_eq!(run.lines.len(), closes_at);
        assert_eq!(
            (run.replies_left, run.polls_left),
            (replies_left, polls_left),
            "the vault gets no request after line {closes_at}"
        );
        assert!(
            matches!(run.result, Err(CliError::Reported(code)) if code == ExitCode::FAILURE),
            "{closes_at}"
        );
    }
}

#[test]
fn create_json_opens_only_the_page_of_its_own_listener() {
    assert!(is_start_page("http://127.0.0.1:1/start"));
    assert!(is_start_page("http://127.0.0.1:65535/start"));
    for other in [
        "http://127.0.0.1:0/start",
        "http://127.0.0.1:65536/start",
        "http://127.0.0.1:+80/start",
        "http://127.0.0.1:/start",
        "http://127.0.0.1:80/start?next=x",
        "http://127.0.0.1:80/start/start",
        "http://127.0.0.1:80@example.test/start",
        "http://127.0.0.2:80/start",
        "https://127.0.0.1:80/start",
        "http://localhost:80/start",
    ] {
        assert!(!is_start_page(other), "{other}");
        let reader = Reader::default();
        let mut lines = JsonLines::new(reader.clone());
        assert!(lines.show(Progress::OpenCreate(other)).is_err());
        assert!(reader.0.borrow().lines.is_empty());
    }
}

#[test]
fn github_app_relay_retry_json_reports_one_line_and_never_completes_for_another_bot() {
    let args = ["--json", "--slug", SLUG].map(str::to_owned);
    for (code, expected) in [
        (
            "relay_unavailable",
            "A service that the vault needs didn't answer.",
        ),
        (
            "relay_slot_expired",
            "The place for this bot's notices ran out.",
        ),
        ("not_found", "The vault no longer has this bot."),
        (
            "github_app_no_relay",
            "This bot has no place for its notices.",
        ),
        (
            "github_app_rotation_pending",
            "The bot's webhook secret is still being changed.",
        ),
        ("unrecognized", "The bot couldn't be finished."),
    ] {
        let reply = || RouteCommit::Refused(format!("{code}/raw-text-canary"));
        let mut bytes = Vec::new();
        let json_error = run_retry_json(&args, |_| reply(), &mut bytes).unwrap_err();
        let terminal_error = run_maintenance("relay-retry", SLUG, |_| reply(), |_| {}).unwrap_err();
        assert_eq!(json_error.exit_code(), terminal_error.exit_code());
        let known = if code == "unrecognized" {
            UNNAMED_FAILURE
        } else {
            code
        };
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            format!("{{\"event\":\"refused\",\"code\":\"{known}\",\"message\":\"{expected}\"}}\n")
        );
    }
    let mut bytes = Vec::new();
    run_retry_json(&args, |_| ok(json!({"slug": SLUG})), &mut bytes).unwrap();
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        format!("{{\"event\":\"done\",\"slug\":\"{SLUG}\"}}\n")
    );
    let mut bytes = Vec::new();
    let error = run_retry_json(&args, |_| ok(json!({"slug": "other-bot"})), &mut bytes)
        .expect_err("another bot's reply must not report the requested bot as done");
    assert_eq!(error.exit_code(), ExitCode::FAILURE);
    assert_eq!(bytes, b"{\"event\":\"refused\",\"code\":\"github_app_failed\",\"message\":\"The bot couldn't be finished.\"}\n");

    let reply = || RouteCommit::VaultRestarting("raw-text-canary".into());
    let mut bytes = Vec::new();
    let json_error = run_retry_json(&args, |_| reply(), &mut bytes).unwrap_err();
    let terminal_error = run_maintenance("relay-retry", SLUG, |_| reply(), |_| {}).unwrap_err();
    assert_eq!(json_error.exit_code(), ExitCode::from(3));
    assert_eq!(json_error.exit_code(), terminal_error.exit_code());
    assert_eq!(bytes, b"{\"event\":\"refused\",\"code\":\"vault_unavailable\",\"message\":\"The vault didn't answer or can't work right now.\"}\n");
}

#[test]
fn github_app_relay_retry_json_args_and_terminal_output_are_unchanged() {
    for args in [
        vec!["--json"],
        vec!["--json", "--slug", "Bad Slug"],
        vec!["--json", "--json", "--slug", SLUG],
    ] {
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        let mut bytes = Vec::new();
        let error = run_retry_json(
            &args,
            |_| panic!("invalid arguments reached vault"),
            &mut bytes,
        )
        .unwrap_err();
        assert_eq!(
            error.exit_code(),
            maintenance_slug(&args, true).unwrap_err().exit_code()
        );
        assert_eq!(bytes, b"{\"event\":\"refused\",\"code\":\"invalid_params\",\"message\":\"The request isn't valid.\"}\n");
    }
    let rotate = ["--slug", SLUG, "--json"].map(str::to_owned);
    assert!(maintenance_slug(&rotate, false).is_err());
    assert!(!super::super::flag_spec("rotate-webhook-secret")
        .1
        .contains(&"--json"));
    for args in [
        vec!["relay-retry", "--slug", SLUG, "--other", "--json"],
        vec!["relay-retry", "--slug", "--json"],
        vec!["rotate-webhook-secret", "--slug", SLUG, "--json"],
    ] {
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        assert!(crate::reject_unknown_args("github-app", &args).is_err());
    }
    let mut output = Vec::new();
    run_maintenance(
        "relay-retry",
        SLUG,
        |_| ok(json!({"slug": SLUG})),
        |line| output.push(format!("{line}\n")),
    )
    .unwrap();
    assert_eq!(output.concat(), "mira-alfonso\n");
}

#[test]
fn github_app_relay_retry_json_v1_records_command_output() {
    use std::{fs, path::PathBuf};
    let args = ["--slug", SLUG, "--json"].map(str::to_owned);
    let mut recordings = Vec::new();
    for (name, code) in [
        ("success", None),
        ("relay-unavailable", Some("relay_unavailable")),
        ("relay-slot-expired", Some("relay_slot_expired")),
        ("not-found", Some("not_found")),
        ("invalid-params", Some("invalid_params")),
    ] {
        let case_args = if code == Some("invalid_params") {
            vec!["--json".to_owned()]
        } else {
            args.to_vec()
        };
        let mut out = Vec::new();
        let result = run_retry_json(
            &case_args,
            |_| match code {
                None => ok(json!({"slug": SLUG})),
                Some(code) => RouteCommit::Refused(format!("{code}/raw-text-canary")),
            },
            &mut out,
        );
        let exit = if result.is_ok() { 0 } else { 1 };
        if let Err(error) = result {
            assert_eq!(error.exit_code(), ExitCode::FAILURE);
        }
        let output = String::from_utf8(out).unwrap();
        assert!(output.ends_with('\n'));
        let lines: Vec<_> = output.lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 1);
        recordings.push(sample(name, &case_args, exit, &lines));
    }
    let bytes = format!("[\n{}\n]\n", recordings.join(",\n"));
    let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sums = format!("{digest}  samples.json\n");
    let dir = std::env::var_os("CK_RETRY_RECORD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-module/tests/fixtures/github-bot-relay-retry-json-v1"
            ))
        });
    if std::env::var_os("CK_RETRY_RECORD_DIR").is_some() {
        fs::write(dir.join("samples.json"), &bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
        println!("samples.json:\n{bytes}SHA256SUMS:\n{sums}");
    } else {
        assert_eq!(fs::read_to_string(dir.join("samples.json")).unwrap(), bytes);
        assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    }
}
