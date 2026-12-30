use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use claustrum_outbound::{
    admin_refusal::AdminRefusal,
    outbound::{management_surface, OutboundClient, RouteCall},
};
use credentials_core::{
    admin_ops::AdminOpBody,
    agent_policy::{valid_app_slug, valid_github_app_agent},
    oauth_login::generate_state,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    admin_client::{self, RouteCommit},
    browser_login::{self, ApproveOn, BrowserAction},
    login_listener::ManifestListener,
    CliError, GlobalArgs,
};

#[path = "github_app_json.rs"]
mod json_lines;

// GitHub Docs, "Registering a GitHub App": names may have at most 34 characters.
const MAX_APP_NAME_CHARS: usize = 34;
const MAX_GITHUB_ORG_CHARS: usize = 39;
const GITHUB_ORIGIN: &str = "https://github.com";
const MANIFEST_APP_URL: &str = "https://cortexkit.io";
const INSTALL_WAIT_LIMIT: Duration = Duration::from_secs(5 * 60);
/// An app can wait in the background, so a person gets more time to choose repositories.
const JSON_INSTALL_WAIT_LIMIT: Duration = Duration::from_secs(30 * 60);
const INSTALL_POLL_INTERVAL: Duration = Duration::from_secs(5);

struct CreateArgs {
    agent: String,
    continue_slug: Option<String>,
    org: Option<String>,
    name: Option<String>,
    no_relay: bool,
    browser: BrowserAction,
    json: bool,
}

impl CreateArgs {
    fn install_wait_limit(&self) -> Duration {
        if self.json {
            JSON_INSTALL_WAIT_LIMIT
        } else {
            INSTALL_WAIT_LIMIT
        }
    }
}

/// Why the creation stopped. The code is for `--json`; the error has the terminal's
/// sentence and the exit code of both. They are chosen together, where the step fails.
#[derive(Debug)]
struct Refused {
    code: &'static str,
    /// The slug of an App that GitHub made and the vault couldn't save.
    unsaved: Option<String>,
    error: Box<CliError>,
}

impl Refused {
    /// A code that `--json` has no sentence for becomes the general one.
    fn new(code: &str, error: CliError) -> Self {
        Self {
            code: json_lines::known_code(code),
            unsaved: None,
            error: Box::new(error),
        }
    }

    fn map_error(self, change: impl FnOnce(CliError) -> CliError) -> Self {
        Self {
            error: Box::new(change(*self.error)),
            ..self
        }
    }
}

impl From<Refused> for CliError {
    fn from(refused: Refused) -> Self {
        *refused.error
    }
}

/// A step of the creation. The terminal and `--json` each have their own way to show it.
enum Progress<'a> {
    /// The new App takes the place of an earlier one. `None` if that one's recorded name is
    /// no valid slug.
    Replaces(Option<&'a str>),
    WithoutRelay,
    /// The loopback page that sends the person on to GitHub's form is ready.
    OpenCreate(&'a str),
    /// The vault already has this App.
    AlreadySaved(&'a str),
    Created {
        slug: &'a str,
        app_id: &'a str,
        /// The name on GitHub's form. The person can change it there.
        name: &'a str,
    },
    /// The App is saved, but no notice arrives. The text says so.
    RelayNotRegistered(&'a str),
    /// GitHub's install page of this App, built from its checked slug.
    OpenInstall(&'a str),
    Installed(&'a str),
    IdentityRecorded,
    Done {
        slug: &'a str,
        notices: Notices,
    },
}

/// What is known about GitHub's notices when the creation ends.
enum Notices {
    /// The new App was made without a destination for them.
    NoDestination,
    /// Whether this computer has the connection that receives them, if the vault could say.
    Connection(Option<bool>),
    /// An App from an earlier run: the vault doesn't say whether its destination is registered.
    Unknown,
}

fn show_in_terminal(
    progress: Progress<'_>,
    browser: BrowserAction,
    present: &mut impl FnMut(BrowserAction, &str),
    emit: &mut impl FnMut(&str),
) {
    match progress {
        Progress::Replaces(old) => {
            let old = old.unwrap_or("its earlier bot");
            emit(&format!("The new bot takes the place of {old}."));
        }
        Progress::WithoutRelay => {
            emit("Warning: this App has no relay; GitHub webhook events will not reach this vault.")
        }
        Progress::OpenCreate(start) => {
            if browser != BrowserAction::Open {
                emit(start);
            }
            present(browser, start);
        }
        Progress::AlreadySaved(_) => {}
        Progress::Created { slug, app_id, .. } => {
            emit(&format!("Slug: {slug}"));
            emit(&format!("App id: {app_id}"));
            emit("Service Connections can now get limited GitHub tokens for this bot.");
        }
        Progress::RelayNotRegistered(message) => emit(message),
        Progress::OpenInstall(url) => {
            emit(&format!("Install: {url}"));
            emit("Choose \"Only select repositories\" when installing the App.");
            present(browser, url);
            emit("Waiting for GitHub to confirm the installation.");
        }
        Progress::Installed(slug) => emit(&format!("GitHub App {slug} is installed.")),
        Progress::IdentityRecorded => emit("GitHub identity is recorded in Agents and Projects."),
        Progress::Done { slug, notices } => {
            if matches!(notices, Notices::Connection(Some(false))) {
                emit(&format!(
                    "GitHub's notices don't reach this computer yet, so {slug} won't see new comments."
                ));
                emit("Connect them once: ck account relay connect github-apps");
            }
        }
    }
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_APP_NAME_CHARS).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

fn default_app_name(display_name: &str) -> Result<String, CliError> {
    let suffix = "-alfonso";
    let capacity = MAX_APP_NAME_CHARS - suffix.len();
    let mut name = String::new();
    let mut separator = false;
    for ch in display_name.chars() {
        if ch.is_ascii_alphanumeric() {
            if separator && !name.is_empty() {
                name.push('-');
            }
            name.push(ch.to_ascii_lowercase());
            separator = false;
            if name.len() >= capacity {
                name.truncate(capacity);
                break;
            }
        } else {
            separator = true;
        }
    }
    if name.is_empty() {
        let mut bytes = [0; 2];
        SystemRandom::new().fill(&mut bytes).map_err(|_| {
            CliError::Io("Could not generate a GitHub App name. Re-run the command.".into())
        })?;
        return Ok(format!("alfonso-bot-{:02x}{:02x}", bytes[0], bytes[1]));
    }
    Ok(format!("{}{suffix}", name.trim_end_matches('-')))
}

async fn agent_display_name(outbound: &OutboundClient, agent: &str) -> Result<String, Refused> {
    let call = |method, params| RouteCall {
        target: management_surface("entorhinal"),
        prelude: None,
        request: json!({"method": method, "params": params}),
    };
    let unavailable = || {
        Refused::new("identity_unavailable", CliError::Io("Could not read Fonso names from Agents and Projects. Check that the module is running and re-run the command.".into()))
    };
    let reply = outbound
        .call(
            "entorhinal-agent-names",
            call("agent.fleet_identity", json!({})),
            claustrum_outbound::outbound::ADMIN_OP_BUDGET,
        )
        .await
        .map_err(|_| unavailable())?;
    let agents = reply["agents"].as_array().ok_or_else(unavailable)?;
    if let Some(record) = agents
        .iter()
        .find(|row| row["agentId"].as_str() == Some(agent))
    {
        return record["displayName"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(unavailable);
    }
    let reply = outbound
        .call(
            "entorhinal-agent-names",
            call("agent.resolve", json!({"agent_id": agent})),
            claustrum_outbound::outbound::ADMIN_OP_BUDGET,
        )
        .await
        .map_err(|_| unavailable())?;
    let (code, message) = match reply["status"].as_str() {
        Some("retired") => ("gone", "The Fonso is retired. Use the ID of a live Fonso."),
        Some("merged") => (
            "gone",
            "The Fonso was merged. Use the ID of the surviving Fonso.",
        ),
        Some("unknown") => (
            "gone",
            "The Fonso ID is unknown. Check the ID and re-run the command.",
        ),
        Some("live") => (
            "identity_unavailable",
            "The Fonso is not in the live list yet. Re-run the command.",
        ),
        _ => return Err(unavailable()),
    };
    Err(Refused::new(code, CliError::Io(message.into())))
}

fn valid_org(org: &str) -> bool {
    (1..=MAX_GITHUB_ORG_CHARS).contains(&org.len())
        && org.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

const CREATE_VALUE_FLAGS: &[&str] = &[
    "--agent",
    "--continue",
    "--org",
    "--name",
    "--approve-on",
    "--browser",
];
const JSON_FLAG: &str = "--json";
const CREATE_SWITCHES: &[&str] = &["--no-relay", "--no-browser", JSON_FLAG];
/// The flags of `create` that `--json` allows beside itself.
const JSON_VALUE_FLAGS: &[&str] = &["--agent", "--org", "--continue"];

pub(crate) fn flag_spec(verb: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match verb {
        "create" => (CREATE_VALUE_FLAGS, CREATE_SWITCHES),
        "relay-retry" => (&["--slug"], &[JSON_FLAG]),
        "rotate-webhook-secret" => (&["--slug"], &[]),
        _ => (&[], &[]),
    }
}

fn create_args(args: &[String]) -> Result<CreateArgs, CliError> {
    let mut values = BTreeMap::new();
    let mut switches = BTreeSet::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        match flag {
            flag if CREATE_VALUE_FLAGS.contains(&flag) => {
                let value = args
                    .next()
                    .filter(|value| {
                        !CREATE_VALUE_FLAGS.contains(value) && !CREATE_SWITCHES.contains(value)
                    })
                    .ok_or_else(|| usage(format!("{flag} requires a value")))?;
                if values.insert(flag, value).is_some() {
                    return Err(usage(format!("{flag} must not be repeated")));
                }
            }
            flag if CREATE_SWITCHES.contains(&flag) => {
                if !switches.insert(flag) {
                    return Err(usage(format!("{flag} must not be repeated")));
                }
            }
            _ => return Err(usage("unexpected argument for github-app create")),
        }
    }
    let continue_slug = values.get("--continue").copied();
    if let Some(slug) = continue_slug {
        if !valid_app_slug(slug) {
            return Err(usage("--continue requires a valid GitHub App slug"));
        }
        if values.contains_key("--org")
            || values.contains_key("--name")
            || switches.contains("--no-relay")
        {
            return Err(usage(
                "--continue cannot be used with --org, --name or --no-relay",
            ));
        }
    }
    let json = switches.contains(JSON_FLAG);
    if json && (switches.len() > 1 || values.keys().any(|flag| !JSON_VALUE_FLAGS.contains(flag))) {
        return Err(usage(
            "--json works only with --agent and optionally --org or --continue",
        ));
    }
    match values.get("--approve-on").copied() {
        None | Some("this") => {}
        Some("other") => return Err(usage("GitHub App creation requires a browser on this computer; --approve-on other is not supported")),
        Some(_) => return Err(usage("--approve-on must be this")),
    }
    let agent = values
        .get("--agent")
        .copied()
        .ok_or_else(|| usage("--agent is required"))?;
    if !valid_github_app_agent(agent) {
        return Err(usage(
            "--agent must be agent_ followed by 8 or 16 lowercase hex digits",
        ));
    }
    let org = values.get("--org").copied();
    if org.is_some_and(|org| !valid_org(org)) {
        return Err(usage("--org must be 1–39 ASCII letters, digits or hyphens"));
    }
    let name = values.get("--name").copied();
    if name.is_some_and(|name| !valid_name(name)) {
        return Err(usage(
            "--name must be 1–34 characters and contain no control characters",
        ));
    }
    let mut browser_flags = Vec::new();
    if let Some(value) = values.get("--browser") {
        browser_flags.extend(["--browser".into(), (*value).into()]);
    }
    if switches.contains("--no-browser") {
        browser_flags.push("--no-browser".into());
    }
    Ok(CreateArgs {
        agent: agent.into(),
        continue_slug: continue_slug.map(str::to_owned),
        org: org.map(str::to_owned),
        name: name.map(str::to_owned),
        no_relay: switches.contains("--no-relay"),
        browser: if json {
            // The program that reads the lines opens the pages. Nobody is asked here.
            BrowserAction::Show
        } else {
            browser_login::browser_action(&browser_flags, ApproveOn::This)?
        },
        json,
    })
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

fn wants_json(args: &[String]) -> bool {
    args.iter().any(|arg| arg == JSON_FLAG)
}

/// A failure before the command itself starts, such as a vault folder that can't be used.
/// JSON creation and relay retry report it on stdout; other forms keep the error.
pub(super) fn could_not_start(args: &[String], error: CliError) -> CliError {
    match args.split_first() {
        Some((verb, args)) if verb == "create" && wants_json(args) => {
            json_lines::refuse(std::io::stdout(), Refused::new("vault_unavailable", error))
        }
        Some((verb, args)) if verb == "relay-retry" && wants_json(args) => {
            json_lines::refuse_retry(std::io::stdout(), Refused::new("vault_unavailable", error))
        }
        _ => error,
    }
}

pub(super) fn cmd(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let commit = |op: AdminOpBody| {
        let Some(path) = &global.subc_conn else {
            return RouteCommit::NoLiveModule(String::new());
        };
        admin_client::commit(
            &global.data_dir,
            &crate::resolver_config(global),
            &global.custody,
            path,
            &op,
            None,
        )
    };
    let (verb, args) = args
        .split_first()
        .ok_or_else(|| usage(help("github-app")))?;
    let verb = verb.as_str();
    match verb {
        "create" => {
            let args = match create_args(args) {
                Err(error) if wants_json(args) => {
                    let refused = Refused::new("invalid_params", error);
                    return Err(json_lines::refuse(std::io::stdout(), refused));
                }
                args => args?,
            };
            let config = crate::resolver_config(global);
            let mut resolved_key = None;
            let display_name = |agent: &str| {
                let Some(path) = &global.subc_conn else {
                    return Err(Refused::new(
                        "vault_unavailable",
                        CliError::Io("Fonso lookup requires a running daemon.".into()),
                    ));
                };
                let outbound = OutboundClient::new(path, None);
                crate::tokio_block_on(agent_display_name(&outbound, agent))
            };
            let poll = |op: AdminOpBody, remaining: Duration| {
                let Some(path) = &global.subc_conn else {
                    return Some(RouteCommit::NoLiveModule(String::new()));
                };
                crate::tokio_block_on(async {
                    tokio::time::timeout(
                        remaining,
                        admin_client::commit_async(
                            &global.data_dir,
                            path,
                            &op,
                            None,
                            &mut resolved_key,
                            |key_id| {
                                admin_client::resolve_signing_key(&config, &global.custody, key_id)
                            },
                        ),
                    )
                    .await
                    .ok()
                })
            };
            let notices = || notices_reach_this_computer(commit(AdminOpBody::Status { v: 1 }));
            if args.json {
                let out = std::io::stdout();
                return json_lines::run_create(&args, commit, display_name, poll, notices, out);
            }
            run_create(
                args,
                commit,
                display_name,
                poll,
                browser_login::pasted_lines,
                |action, url| {
                    browser_login::present(
                        action,
                        url,
                        |url| crate::open_in_browser(action, url),
                        browser_login::copy_link,
                    )
                },
                notices,
                |line| println!("{line}"),
            )
        }
        "relay-retry" | "rotate-webhook-secret" => {
            let json = verb == "relay-retry" && wants_json(args);
            if json {
                return run_retry_json(args, commit, std::io::stdout());
            }
            let slug = maintenance_slug(args, false)?;
            run_maintenance(verb, slug, commit, |line| println!("{line}"))
        }
        _ => Err(usage(help("github-app"))),
    }
}

fn run_retry_json(
    args: &[String],
    commit: impl FnOnce(AdminOpBody) -> RouteCommit,
    mut out: impl std::io::Write,
) -> Result<(), CliError> {
    let slug = maintenance_slug(args, true).map_err(|error| {
        json_lines::refuse_retry(&mut out, Refused::new("invalid_params", error))
    })?;
    run_maintenance_refused("relay-retry", slug, commit, |_| {})
        .map_err(|refused| json_lines::refuse_retry(&mut out, refused))?;
    json_lines::retry_done(&mut out, slug)
}

fn maintenance_slug(args: &[String], json: bool) -> Result<&str, CliError> {
    if json && args.iter().filter(|arg| arg.as_str() == JSON_FLAG).count() != 1 {
        return Err(usage("--json must not be repeated"));
    }
    let args: Vec<_> = args
        .iter()
        .filter(|arg| !json || arg.as_str() != JSON_FLAG)
        .collect();
    let [flag, slug] = args.as_slice() else {
        return Err(usage("expected --slug <slug>"));
    };
    if flag.as_str() != "--slug" || !valid_app_slug(slug) {
        return Err(usage("expected --slug with a valid GitHub App slug"));
    }
    Ok(slug)
}

fn run_maintenance(
    verb: &str,
    slug: &str,
    commit: impl FnOnce(AdminOpBody) -> RouteCommit,
    emit: impl FnMut(&str),
) -> Result<(), CliError> {
    run_maintenance_refused(verb, slug, commit, emit).map_err(Into::into)
}

fn run_maintenance_refused(
    verb: &str,
    slug: &str,
    commit: impl FnOnce(AdminOpBody) -> RouteCommit,
    mut emit: impl FnMut(&str),
) -> Result<(), Refused> {
    let rotate = verb == "rotate-webhook-secret";
    let result = result(commit(if rotate {
        AdminOpBody::GitHubAppWebhookRotate {
            v: 1,
            slug: slug.into(),
        }
    } else {
        AdminOpBody::GitHubAppRelayRetry {
            v: 1,
            slug: slug.into(),
        }
    }))?;
    if result["slug"].as_str() != Some(slug) {
        return Err(bad_reply());
    }
    if rotate && result["repeated_put"].as_bool().ok_or_else(bad_reply)? {
        emit("Warning: the relay accepts the old secret for only 10 minutes from its first acceptance of the candidate.");
        emit("The relay does not promise to preserve that grace period across a repeated PUT.");
    }
    emit(slug);
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Prepared {
    Absent {
        default_permissions: BTreeMap<String, String>,
        default_events: Vec<String>,
        /// The slug of the App whose place the new one takes.
        #[serde(default)]
        replaces: Option<String>,
    },
    Pending {
        slug: String,
    },
    Installed {
        slug: String,
    },
}

#[derive(Deserialize)]
struct RelaySlot {
    slot: String,
    webhook_url: String,
}

#[allow(clippy::too_many_arguments)] // Each step outside this process is its own test seam.
fn run_create(
    args: CreateArgs,
    commit: impl FnMut(AdminOpBody) -> RouteCommit,
    display_name: impl FnOnce(&str) -> Result<String, Refused>,
    poll: impl FnMut(AdminOpBody, Duration) -> Option<RouteCommit>,
    pasted: impl FnOnce() -> browser_login::PastedLines,
    mut present: impl FnMut(BrowserAction, &str),
    notices: impl FnOnce() -> Option<bool>,
    mut emit: impl FnMut(&str),
) -> Result<(), CliError> {
    create(
        &args,
        commit,
        display_name,
        poll,
        pasted,
        notices,
        |progress| {
            show_in_terminal(progress, args.browser, &mut present, &mut emit);
            Ok(())
        },
    )
    .map_err(CliError::from)
}

/// Create, install and record the App, or finish one that the vault already has. `tell`
/// shows each step; its error ends the creation at once.
fn create(
    args: &CreateArgs,
    mut commit: impl FnMut(AdminOpBody) -> RouteCommit,
    display_name: impl FnOnce(&str) -> Result<String, Refused>,
    mut poll: impl FnMut(AdminOpBody, Duration) -> Option<RouteCommit>,
    pasted: impl FnOnce() -> browser_login::PastedLines,
    notices: impl FnOnce() -> Option<bool>,
    mut tell: impl FnMut(Progress<'_>) -> Result<(), Refused>,
) -> Result<(), Refused> {
    let prepare = || AdminOpBody::GitHubAppManifestPrepare {
        v: 1,
        agent: args.agent.clone(),
    };
    let prepared: Prepared =
        serde_json::from_value(result(commit(prepare()))?).map_err(|_| bad_reply())?;
    if args.continue_slug.as_ref().is_some_and(|expected| {
        !matches!(&prepared, Prepared::Pending { slug } | Prepared::Installed { slug }
            if slug == expected)
    }) {
        return Err(Refused::new(
            "not_found",
            CliError::Io(
                "The vault has no such bot for this Fonso, and nothing was created at GitHub. \
                 Run the command without `--continue` to create a new bot."
                    .into(),
            ),
        ));
    }
    let (default_permissions, default_events, replaces) = match prepared {
        Prepared::Absent {
            default_permissions,
            default_events,
            replaces,
        } => (default_permissions, default_events, replaces),
        Prepared::Pending { ref slug } | Prepared::Installed { ref slug } => {
            if !valid_app_slug(slug) {
                return Err(bad_reply());
            }
            tell(Progress::AlreadySaved(slug))?;
            wait_for_install(
                args,
                slug,
                matches!(prepared, Prepared::Pending { .. }),
                &mut poll,
                &mut tell,
                args.install_wait_limit(),
            )?;
            let notices = if args.no_relay || args.json {
                Notices::Unknown
            } else {
                Notices::Connection(notices())
            };
            return tell(Progress::Done { slug, notices });
        }
    };
    let display = display_name(&args.agent)?;
    let name = match &args.name {
        Some(name) => name.clone(),
        None => default_app_name(&display)
            .map_err(|error| Refused::new(json_lines::UNNAMED_FAILURE, error))?,
    };
    if let Some(old) = replaces {
        // Agents and Projects keeps this name as text, so show only a valid slug.
        tell(Progress::Replaces(
            valid_app_slug(&old).then_some(old.as_str()),
        ))?;
    }
    // GitHub makes the App as soon as the person confirms its form. A no after that would
    // leave an App there that nothing can use.
    let approval_id = approval_id(commit(AdminOpBody::GitHubAppCreateApprove {
        v: 1,
        agent: args.agent.clone(),
    }))?;
    let relay = if args.no_relay {
        None
    } else {
        match commit(AdminOpBody::GitHubAppRelaySlotOpen { v: 1 }) {
            RouteCommit::Refused(message) if code(&message) == "relay_unavailable_for_account" => {
                None
            }
            reply => {
                Some(serde_json::from_value::<RelaySlot>(result(reply)?).map_err(|_| bad_reply())?)
            }
        }
    };
    let has_relay = relay.is_some();
    if !has_relay {
        tell(Progress::WithoutRelay)?;
    }

    let not_ready =
        |message: &str| Refused::new(json_lines::UNNAMED_FAILURE, CliError::Io(message.into()));
    let listener =
        ManifestListener::bind().ok_or_else(|| not_ready("Could not bind a loopback listener."))?;
    let start = listener
        .start_url()
        .map_err(|_| not_ready("Could not read the loopback address."))?;
    let redirect = listener
        .redirect_url()
        .map_err(|_| not_ready("Could not read the loopback address."))?;
    let state = generate_state()
        .map_err(|_| not_ready("Could not generate a GitHub App callback state."))?;
    let org_path = args
        .org
        .as_deref()
        .map(|org| format!("/organizations/{org}"))
        .unwrap_or_default();
    let action = format!("{GITHUB_ORIGIN}{org_path}/settings/apps/new?state={state}");
    let mut manifest = json!({
        "name": name,
        "url": MANIFEST_APP_URL,
        "redirect_url": redirect,
        "public": false,
        "default_permissions": default_permissions,
        "default_events": default_events,
    });
    if let Some(relay) = &relay {
        manifest["hook_attributes"] = json!({"url": relay.webhook_url, "active": true});
    }
    let callback = {
        // Nothing can be pasted with `--json`, so the terminal stays as it is.
        let _hidden = if args.json {
            None
        } else {
            Some(
                browser_login::HiddenPaste::begin()
                    .map_err(|error| not_ready(&format!("hiding callback input: {error}")))?,
            )
        };
        tell(Progress::OpenCreate(&start))?;
        crate::tokio_block_on(listener.wait(&action, &manifest, &state, pasted()))
            .map_err(|message| Refused::new("create_not_finished", CliError::Io(message.into())))?
    };
    let completion = commit(AdminOpBody::GitHubAppCreateComplete {
        v: 1,
        code: callback,
        agent: args.agent.clone(),
        slot: relay.map(|slot| slot.slot),
        approval_id,
    });
    // A lost transport reply is not a refusal. The first op may have consumed the
    // code and saved the App, so only the read-only agent check is safe here.
    if matches!(completion, RouteCommit::Indeterminate(_)) {
        let guidance = match result(commit(prepare())).ok().and_then(|reply| serde_json::from_value(reply).ok()) {
            Some(Prepared::Pending { slug } | Prepared::Installed { slug }) => {
                let rerun = if valid_app_slug(&slug) {
                    tell(Progress::AlreadySaved(&slug))?;
                    format!("ck auth github-app create --agent {} --continue {slug}", args.agent)
                } else {
                    format!("ck auth github-app create --agent {}", args.agent)
                };
                format!("The vault could not confirm whether this request attempted a write. An App is saved for this Fonso. Check GitHub and `ck auth list`, then re-run `{rerun}`.")
            }
            _ => format!("github_app_conversion_unknown: The vault could not confirm whether it attempted a write. Check GitHub for the App named {name:?} and check `ck auth list` before starting again."),
        };
        return Err(Refused::new(
            "github_app_conversion_unknown",
            CliError::RouteIndeterminate(guidance),
        ));
    }
    if let RouteCommit::Refused(message) = &completion {
        let guidance = match code(message) {
            "github_app_agent_exists" => Some(format!("github_app_agent_exists: No vault write was attempted. Delete the unconverted GitHub App named {name:?}.")),
            "github_app_code_invalid" => Some(format!("github_app_code_invalid: No vault write was attempted. Delete the App named {name:?} if it exists, then rerun creation.")),
            "github_app_conversion_unknown" => Some(format!("github_app_conversion_unknown: No vault write was attempted. Check GitHub for the App named {name:?} before deleting it or starting again.")),
            _ => None,
        };
        if let Some(guidance) = guidance {
            return Err(Refused::new(
                code(message),
                CliError::RouteRefused(guidance),
            ));
        }
    }
    let no_write =
        format!("No vault write was attempted. Check GitHub for the App named {name:?}.");
    let reply = result(completion).map_err(|refused| {
        refused.map_error(|error| match error {
            CliError::RouteRefused(reason) => {
                CliError::RouteRefused(format!("{reason}. {no_write}"))
            }
            CliError::LocalFailure(reason) => {
                CliError::LocalFailure(format!("{reason}. {no_write}"))
            }
            // The vault asked again, because the first yes ran out or the vault restarted.
            error @ CliError::Approval(_) => error.with_hint(format!(
                "The App isn't saved here. Delete the GitHub App named {name:?}, then run the \
                 command again."
            )),
            error => error,
        })
    })?;
    let (slug, relay_warning) = report_creation(reply, &name, &mut tell)?;
    wait_for_install(
        args,
        &slug,
        true,
        &mut poll,
        &mut tell,
        args.install_wait_limit(),
    )?;
    if let Some(warning) = relay_warning {
        return Err(Refused::new(
            "relay_registration_failed",
            CliError::Io(warning),
        ));
    }
    // Without a relay slot no notice arrives, and connecting this computer would not change it.
    let notices = if has_relay {
        Notices::Connection(notices())
    } else {
        Notices::NoDestination
    };
    tell(Progress::Done {
        slug: &slug,
        notices,
    })
}

/// The id of the yes that the completion brings along, or `None` when it brings none: this
/// safety level asks nobody, or an older vault asks only when the App is saved.
fn approval_id(reply: RouteCommit) -> Result<Option<String>, Refused> {
    if let RouteCommit::Refused(message) = &reply {
        if AdminRefusal::read(message).unknown_op() == Some("admin.github_app_create_approve") {
            return Ok(None);
        }
    }
    let reply = result(reply).map_err(|refused| {
        refused.map_error(|error| match error {
            error @ CliError::Approval(_) => {
                error.with_hint("Nothing was created at GitHub.".into())
            }
            error => error,
        })
    })?;
    match reply.get("approval_id") {
        Some(Value::Null) => Ok(None),
        Some(Value::String(id)) => Ok(Some(id.clone())),
        _ => Err(bad_reply()),
    }
}

/// The record `ck account relay connect github-apps` makes. Service Connections reads
/// GitHub's notices about every bot on this computer with it.
const NOTICES_RECORD: &str = "relay:github-apps";

/// `None` if the vault gave no usable list: then nothing is claimed about the connection.
fn notices_reach_this_computer(status: RouteCommit) -> Option<bool> {
    let RouteCommit::Committed(status) = status else {
        return None;
    };
    let records = status["credentials"].as_array()?;
    Some(
        records
            .iter()
            .any(|row| row["id"] == NOTICES_RECORD && row["state"] == "active"),
    )
}

fn report_creation(
    reply: Value,
    name: &str,
    tell: &mut impl FnMut(Progress<'_>) -> Result<(), Refused>,
) -> Result<(String, Option<String>), Refused> {
    let slug = reply["slug"].as_str().filter(|slug| valid_app_slug(slug));
    let app_id = reply["app_id"].as_str().filter(|id| {
        id.parse::<u64>()
            .is_ok_and(|n| n > 0 && n.to_string() == *id)
    });
    let outcome = reply["outcome"].as_str();
    if outcome == Some("github_app_unsaved") {
        let target = match slug {
            Some(slug) => format!("named {name:?} with slug {slug}"),
            None => format!("named {name:?}"),
        };
        let write = match reply["cause"].as_str() {
            Some("reply_invalid" | "busy") => "No vault write was attempted.",
            Some("github_app_exists" | "github_app_agent_exists" | "store_failed") => {
                "The vault attempted to save the App but could not."
            }
            _ => "The vault did not report whether it attempted a write.",
        };
        return Err(Refused {
            unsaved: slug.map(str::to_owned),
            ..Refused::new(
                "github_app_unsaved",
                CliError::Io(format!(
                    "github_app_unsaved: {write} Delete the unsaved GitHub App {target}."
                )),
            )
        });
    }
    let invalid_completion = || {
        Refused::new("github_app_conversion_unknown", CliError::Io(format!(
        "The daemon did not confirm whether it attempted a write. Check `ck auth list` and check GitHub for the App named {name:?} before starting again."
    )))
    };
    if !matches!(outcome, Some("created" | "relay_registration_failed")) {
        return Err(invalid_completion());
    }
    let (Some(slug), Some(app_id)) = (slug, app_id) else {
        return Err(invalid_completion());
    };
    let install_url = format!("{GITHUB_ORIGIN}/apps/{slug}/installations/new");
    if reply["install_url"].as_str() != Some(&install_url)
        || reply["policy_token_granted"].as_bool() != Some(true)
    {
        return Err(invalid_completion());
    }
    tell(Progress::Created { slug, app_id, name })?;
    let relay_warning = if outcome == Some("relay_registration_failed") {
        let mut message = format!("relay_registration_failed: The App is saved (GitHub name {name:?}), but webhook events will not arrive without relay registration.");
        if reply["cause"].as_str() == Some("relay_unavailable") {
            message.push_str(&format!(
                " Try `ck auth github-app relay-retry --slug {slug}`."
            ));
        }
        tell(Progress::RelayNotRegistered(&message))?;
        Some(message)
    } else {
        None
    };
    Ok((slug.into(), relay_warning))
}

fn wait_for_install(
    args: &CreateArgs,
    slug: &str,
    mut show_install: bool,
    poll: &mut impl FnMut(AdminOpBody, Duration) -> Option<RouteCommit>,
    tell: &mut impl FnMut(Progress<'_>) -> Result<(), Refused>,
    budget: Duration,
) -> Result<(), Refused> {
    let deadline = Instant::now() + budget;
    let mut showed_install = false;
    let rerun = format!(
        "ck auth github-app create --agent {} --continue {slug}",
        args.agent
    );
    loop {
        if show_install && !showed_install {
            let url = format!("{GITHUB_ORIGIN}/apps/{slug}/installations/new");
            tell(Progress::OpenInstall(&url))?;
            showed_install = true;
        }
        let Some(remaining) = remaining_install_time(deadline, Instant::now()) else {
            break;
        };
        let op = AdminOpBody::GitHubAppInstallCheck {
            v: 1,
            agent: args.agent.clone(),
        };
        let Some(reply) = poll(op, remaining) else {
            break;
        };
        let reply = match reply {
            RouteCommit::Indeterminate(_) => json!({"status": "retry"}),
            reply => result(reply).map_err(|refused| {
                refused.map_error(|error| {
                    error.with_hint(format!("The App is saved. Re-run `{rerun}` to finish."))
                })
            })?,
        };
        match reply["status"].as_str() {
            Some("installed") => {
                tell(Progress::Installed(slug))?;
                return match reply.get("identity_error") {
                    Some(Value::Null) => tell(Progress::IdentityRecorded),
                    Some(Value::String(code)) => Err(identity_failure(code, &rerun)),
                    _ => Err(bad_reply()),
                };
            }
            Some("pending") if !showed_install => {
                show_install = true;
                continue;
            }
            Some("pending" | "retry") => {}
            _ => return Err(bad_reply()),
        }
        std::thread::sleep(
            INSTALL_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    Err(Refused::new("install_not_finished", CliError::Io(format!(
        "The App is saved and waiting for install. The running vault goes on looking for the installation for a week and then uses the bot by itself. Re-run `{rerun}` to check at once."
    ))))
}

fn remaining_install_time(deadline: Instant, now: Instant) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(now);
    (!remaining.is_zero()).then_some(remaining)
}

fn identity_failure(code: &str, rerun: &str) -> Refused {
    let reason = match code {
        "gone" => "Agents and Projects says the Fonso is gone (retired or merged). Check the Fonso's status before retrying.",
        "github_identity_conflict" => "The Fonso already has a different GitHub identity. Nothing was overwritten. Resolve the conflict in Agents and Projects.",
        "github_app_agent_exists" => "This vault still has the key of the Fonso's earlier bot, so the earlier bot was not replaced. Remove its key with `ck auth remove` before retrying.",
        "agent_held_elsewhere" => "The Fonso no longer lives on this computer, so its earlier bot was not replaced.",
        "invalid_state" => "The Fonso is moving to another computer, so its earlier bot was not replaced. Wait for the move to finish.",
        "agent_residence_unknown" => "It isn't known yet where the Fonso lives, so its earlier bot was not replaced. Wait a few minutes.",
        "identity_replace_unsupported" => "Agents and Projects on this computer can't replace a bot yet. Run `ck upgrade` before retrying.",
        "caller_forbidden" => "Agents and Projects did not allow the vault to write the identity. Check the vault's route configuration.",
        "multiple_installations" => "GitHub reports more than one installation. Remove the extra installations before retrying.",
        "bot_user_unavailable" => "GitHub did not confirm the App's bot user. Check the App on GitHub before retrying.",
        _ => "Could not confirm the identity in Agents and Projects. Check that the module is reachable.",
    };
    let code = match json_lines::known_code(code) {
        json_lines::UNNAMED_FAILURE => "identity_unavailable",
        known => known,
    };
    Refused::new(
        code,
        CliError::Io(format!(
            "The App remains installed. {reason} To retry the identity write, re-run `{rerun}`."
        )),
    )
}

fn code(reason: &str) -> &str {
    reason.split_once('/').map_or("", |(code, _)| code)
}

fn bad_reply() -> Refused {
    Refused::new(
        json_lines::UNNAMED_FAILURE,
        CliError::Io(
            "The daemon returned an invalid GitHub App reply. Check `ck auth list`.".into(),
        ),
    )
}

fn result(reply: RouteCommit) -> Result<Value, Refused> {
    let unavailable = |error| Err(Refused::new("vault_unavailable", error));
    match reply {
        RouteCommit::Committed(value) => Ok(value),
        RouteCommit::NoLiveModule(_) => unavailable(CliError::LocalFailure("GitHub App commands require the running vault daemon on this computer".into())),
        RouteCommit::VaultRestarting(message) => unavailable(CliError::VaultRestarting(message)),
        RouteCommit::VaultClosed(message) => unavailable(CliError::VaultClosed(message)),
        RouteCommit::LocalFailure(_) => unavailable(CliError::LocalFailure("could not authorize the GitHub App request; check the local vault key".into())),
        RouteCommit::Indeterminate(_) => unavailable(CliError::RouteIndeterminate("The daemon did not confirm the GitHub App operation. Check the vault before repeating it.".into())),
        // Relay and GitHub can return arbitrary text. Only render the daemon's
        // known codes, never raw refusal messages or transport errors.
        RouteCommit::Refused(message) => {
            let code = code(&message);
            if let Some(error) = CliError::route_approval_refusal(&message) {
                return Err(Refused::new(code, error));
            }
            Err(Refused::new(code, CliError::RouteRefused(match code {
            known @ ("agent_invalid" | "policy_unavailable"
                | "invalid_params" | "not_found" | "github_app_inactive" | "github_app_no_relay"
                | "relay_slot_limit" | "relay_unavailable" | "relay_unavailable_for_account"
                | "relay_request_refused" | "relay_reply_invalid" | "relay_slot_expired"
                | "relay_app_mismatch" | "audit_write_failed" | "github_app_install_mismatch") => known.into(),
             "github_app_agent_exists" => "github_app_agent_exists: This vault still has the key of the Fonso's present bot. Nothing was created at GitHub. To replace the bot, remove its key first: find it with `ck auth list`, then run `ck auth remove --id github_app:<name>`.".into(),
             "github_identity_conflict" => "github_identity_conflict: A person set another GitHub identity for this Fonso, and the vault never replaces that. Nothing was created at GitHub. Clear it in Agents and Projects first.".into(),
             "gone" => "gone: Agents and Projects has no live Fonso with this ID (unknown, retired or merged). Nothing was created at GitHub. Check the ID and re-run the command.".into(),
             "agent_residence_unknown" => "agent_residence_unknown: It isn't known yet where this Fonso lives. Nothing was created at GitHub. Wait a few minutes, then try again.".into(),
             "identity_replace_unsupported" => "identity_replace_unsupported: Agents and Projects on this computer can't replace a bot yet. Nothing was created at GitHub. Run `ck upgrade`, then try again.".into(),
             "identity_unavailable" => "identity_unavailable: Could not read the Fonso's GitHub identity in Agents and Projects. Nothing was created at GitHub. Check that the module is running and re-run the command.".into(),
             "caller_forbidden" => "caller_forbidden: Agents and Projects did not allow the vault to read the Fonso's GitHub identity. Nothing was created at GitHub. Check the vault's route configuration.".into(),
             "agent_held_elsewhere" => "agent_held_elsewhere: this Fonso now lives on another computer; create or bind its GitHub App there".into(),
             "fleet_unnamed" => "This computer has no shared list of Fonsos and projects yet, and bot approvals need it. Nothing was created at GitHub. Run `ck projects log enable`, then try again.".into(),
             "machine_id_missing" => "This computer has no ID from CortexKit yet, and bot approvals need it. Nothing was created at GitHub. Run `ck module restart claustrum`, then try again.".into(),
             "invalid_state" => "invalid_state: wait for the Fonso's move to finish before changing its GitHub App".into(),
            "github_app_rotation_pending" => "github_app_rotation_pending: Run `rotate-webhook-secret` for this App to resume rotation.".into(),
            "github_app_hook_update_failed" => "github_app_hook_update_failed: If the relay accepted the new secret, deliveries using the old secret stop about 10 minutes after acceptance. Rerun `rotate-webhook-secret` now to resume this rotation.".into(),
            _ => "the GitHub App operation was not admitted".into(),
            })))
        }
    }
}

pub(super) fn help(verb: &str) -> &'static str {
    match verb {
        "github-app create" => {
            "ck auth github-app create --agent <id> [--org <login>] [--name <name>]\n\
            \x20 [--no-relay] [--browser open|copy|show] [--no-browser] [--approve-on this]\n\
            ck auth github-app create --agent <id> --continue <slug>\n\
            \x20 [--browser open|copy|show] [--no-browser] [--approve-on this]\n\
            ck auth github-app create --agent <id> [--org <login> | --continue <slug>]\n\
            \x20 --json\n\n\
            \x20 --agent <id>        registry ID of your Fonso\n\
            \x20 --continue <slug>   finish only the saved App with this exact slug\n\
            \x20 --org <login>       register the App in a GitHub organization\n\
            \x20 --name <name>       override the default <fonso-name>-alfonso\n\
            \x20 --no-relay          create without webhook relay delivery\n\
            \x20 --browser <action>  open, copy or show the create and install URLs\n\
            \x20 --no-browser        show the URL without opening a browser\n\
            \x20 --approve-on this   approve on this computer (the only supported place)\n\
            \x20 --json              print one JSON object per line for an app that opens\n\
            \x20                     the links itself; only with --agent and optionally\n\
            \x20                     --org or --continue\n\n\
            NOTES\n\
            Create a private GitHub App for a Fonso (your long-lived AI partner).\n\
            If the Fonso's name has no ASCII letters or digits, the default is\n\
            alfonso-bot- followed by four random lowercase hex digits. You can edit the\n\
            suggested name on GitHub.\n\
            At the safety level Careful, the vault checks that it's you before GitHub\n\
            opens. At Locked it refuses, and nothing is created.\n\
            Approve the form in a browser on this computer. You may paste the full\n\
            callback URL in the terminal.\n\
            The running daemon stores the App key and registers its webhook with the\n\
            relay unless you use --no-relay. The CLI sees neither secret. Creation also\n\
            grants Service Connections exact policy_token access to the App, so it can\n\
            mint limited GitHub tokens for this bot.\n\
            Install the App on GitHub. It stays hidden from consumers until GitHub\n\
            confirms the install; the vault then records the Fonso's GitHub identity.\n\
            Use --continue <slug> to finish installation or retry the identity write.\n\
            If the vault has no App with that slug for the Fonso, nothing is created.\n\
            Do not combine --continue with --org, --name or --no-relay.\n\
            If the key of the Fonso's earlier bot is no longer in the vault, the new bot\n\
            takes its place. The Fonso must live on this computer.\n\
            With --json the command opens, copies and reads nothing. Each line has an\n\
            \"event\": open, created, installed, then done or refused as the last one. It\n\
            waits 30 minutes for the install, not 5. The create link is private: don't\n\
            show it or save it."
        }
        "github-app relay-retry" => {
            "ck auth github-app relay-retry --slug <slug> [--json]\n\n\
            \x20 --slug <slug>  GitHub App slug\n\
            \x20 --json         print one JSON result for an app\n\n\
            NOTES\n\
            Complete an existing slot using the saved App and its current secret.\n\
            No new slot is opened. Resume a pending rotation before retrying."
        }
        "github-app rotate-webhook-secret" => {
            "ck auth github-app rotate-webhook-secret --slug <slug>\n\n\
            \x20 --slug <slug>  GitHub App slug\n\n\
            NOTES\n\
            Update the relay first, then GitHub. If interrupted, run the same command\n\
            again to resume the pending rotation without generating another secret."
        }
        _ => {
            "ck auth github-app <command> [flags]\n\n\
            \x20 create                 Create or continue a private App for a Fonso.\n\
            \x20 relay-retry            Retry registration of a saved App's relay slot.\n\
            \x20 rotate-webhook-secret  Rotate or resume rotation of the webhook secret.\n\n\
            Run `ck auth help github-app <command>` for details."
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpStream,
        thread,
        time::Duration,
    };

    use super::*;

    const AGENT: &str = "agent_0123456789abcdef";
    const CODE: &str = "manifest-code-redaction-canary";
    const APPROVAL: &str = "00112233445566778899aabbccddeeff";
    const NAME: &str = "agent \"quoted\" <name> & more";
    const MARKERS: [&str; 5] = [
        "-----BEGIN armour-marker-----",
        "webhook-marker",
        "client-marker",
        "machine-marker",
        CODE,
    ];

    fn no_paste() -> browser_login::PastedLines {
        tokio::sync::mpsc::channel(1).1.into()
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).into()).collect()
    }

    fn get(url: &str) -> String {
        let (address, path) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once('/')
            .unwrap();
        let mut socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(socket, "GET /{path} HTTP/1.1\r\nHost: {address}\r\n\r\n").unwrap();
        let mut body = String::new();
        socket.read_to_string(&mut body).unwrap();
        body
    }

    fn start_form(start: &str, wrong_state: bool, relay: bool) {
        assert!(start.starts_with("http://127.0.0.1:"));
        assert!(get(&start.replace("/start", "/favicon.ico")).starts_with("HTTP/1.1 404"));
        let page = get(start);
        assert!(page.starts_with("HTTP/1.1 200"));
        assert!(page.contains("document.forms[0].submit()"));
        let action = page
            .split_once("action=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        let state = action
            .strip_prefix("https://github.com/organizations/example-org/settings/apps/new?state=")
            .unwrap();
        assert!(!state.is_empty() && state != "wrong");
        let encoded = page
            .split_once("name=\"manifest\" value=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        assert!(encoded.contains("&lt;name&gt;") && !encoded.contains("<name>"));
        let decoded = encoded
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        let manifest: Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(manifest["name"], NAME);
        assert_eq!(manifest["url"], "https://cortexkit.io");
        assert_eq!(manifest["public"], false);
        assert_eq!(manifest["default_permissions"], json!({"issues":"read"}));
        assert_eq!(manifest["default_events"], json!(["issues"]));
        let hook = relay.then(|| json!({"url":"https://hooks.cortexkit.io/v1/github/apps/slot/webhook", "active": true}));
        assert_eq!(manifest.get("hook_attributes"), hook.as_ref());
        let target = manifest["redirect_url"].as_str().unwrap();
        assert_eq!(target, start.replace("/start", "/auth/github-app/callback"));
        let state = if wrong_state { "wrong" } else { state };
        let response = get(&format!("{target}?code={CODE}&state={state}"));
        assert!(response.starts_with(if wrong_state {
            "HTTP/1.1 400"
        } else {
            "HTTP/1.1 200"
        }));
        assert!(MARKERS
            .iter()
            .all(|marker| !page.contains(marker) && !response.contains(marker)));
    }

    fn prepared() -> RouteCommit {
        RouteCommit::Committed(
            json!({"status":"absent", "default_permissions":{"issues":"read"}, "default_events":["issues"]}),
        )
    }

    fn completion(outcome: &str, cause: &str) -> RouteCommit {
        RouteCommit::Committed(json!({
            "outcome":outcome, "cause":cause, "slug":"created-app", "app_id":"9007199254740993",
            "install_url":"https://github.com/apps/created-app/installations/new", "ignored":MARKERS,
            "policy_token_granted":true,
        }))
    }

    fn exercise_create(
        wrong_state: bool,
        relay: bool,
        responses: Vec<RouteCommit>,
    ) -> (Vec<&'static str>, String, Result<(), CliError>) {
        let mut args = strings(&[
            "--agent",
            AGENT,
            "--org",
            "example-org",
            "--name",
            NAME,
            "--browser",
            "open",
        ]);
        if !relay {
            args.push("--no-relay".into());
        }
        let mut calls = Vec::new();
        let mut stdout = String::new();
        let mut responses = responses.into_iter();
        let mut browser = None;
        let result = run_create(
            create_args(&args).unwrap(),
            |op| {
                calls.push(op.op_name());
                match op {
                    AdminOpBody::GitHubAppCreateApprove { agent, .. } => {
                        assert_eq!(agent, AGENT);
                        return RouteCommit::Committed(json!({"approval_id": APPROVAL}));
                    }
                    AdminOpBody::GitHubAppCreateComplete {
                        code,
                        agent,
                        slot,
                        approval_id,
                        ..
                    } => {
                        assert!(code == CODE);
                        assert_eq!(agent, AGENT);
                        assert_eq!(slot.as_deref(), relay.then_some("slot"));
                        assert_eq!(approval_id.as_deref(), Some(APPROVAL));
                    }
                    _ => {}
                }
                responses.next().expect("unexpected admin call")
            },
            |agent| {
                assert_eq!(agent, AGENT);
                Ok("雪".into())
            },
            |op, _| {
                assert!(
                    matches!(op, AdminOpBody::GitHubAppInstallCheck { agent, .. } if agent == AGENT)
                );
                Some(RouteCommit::Committed(
                    json!({"status": "installed", "identity_error": null}),
                ))
            },
            no_paste,
            |action, start| {
                assert_eq!(action, BrowserAction::Open);
                if start.starts_with("http://127.0.0.1:") {
                    let start = start.to_owned();
                    browser = Some(thread::spawn(move || {
                        start_form(&start, wrong_state, relay)
                    }));
                } else {
                    assert_eq!(
                        start,
                        "https://github.com/apps/created-app/installations/new"
                    );
                }
            },
            || Some(true),
            |line| {
                stdout.push_str(line);
                stdout.push('\n');
            },
        );
        browser.unwrap().join().unwrap();
        assert!(responses.next().is_none());
        let output = format!(
            "{stdout}{}",
            result
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_default()
        );
        assert!(
            MARKERS.iter().all(|marker| !output.contains(marker)),
            "secret appeared in CLI output"
        );
        (calls, stdout, result)
    }

    #[test]
    fn github_app_name_accepts_34_characters_and_refuses_35() {
        assert!(create_args(&strings(&[
            "--agent",
            AGENT,
            "--name",
            &"é".repeat(34),
            "--no-browser"
        ]))
        .is_ok());
        assert!(create_args(&strings(&[
            "--agent",
            AGENT,
            "--name",
            &"é".repeat(35),
            "--no-browser"
        ]))
        .is_err());
    }

    #[test]
    fn github_app_default_name_normalizes_and_reserves_space_for_alfonso() {
        assert_eq!(default_app_name("STRIATUM").unwrap(), "striatum-alfonso");
        assert_eq!(
            default_app_name("--Two _ Spots 🐙 NOW---").unwrap(),
            "two-spots-now-alfonso"
        );
        assert_eq!(
            default_app_name(&"A".repeat(27)).unwrap(),
            format!("{}-alfonso", "a".repeat(26))
        );
        assert_eq!(
            default_app_name(&format!("{} - B", "A".repeat(25))).unwrap(),
            format!("{}-alfonso", "a".repeat(25))
        );
    }

    #[test]
    fn github_app_default_name_uses_neutral_hex_when_no_ascii_alphanumeric_remains() {
        for display_name in ["雪", "! 🐙"] {
            let name = default_app_name(display_name).unwrap();
            let suffix = name.strip_prefix("alfonso-bot-").unwrap();
            assert_eq!(suffix.len(), 4);
            assert!(suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert!(valid_name(&name));
        }
    }

    #[test]
    fn github_app_install_deadline_accepts_last_millisecond_and_refuses_at_cutoff() {
        let start = Instant::now();
        let deadline = start + INSTALL_WAIT_LIMIT;
        assert_eq!(
            remaining_install_time(deadline, start + Duration::from_millis(299_999)),
            Some(Duration::from_millis(1))
        );
        assert_eq!(
            remaining_install_time(deadline, start + Duration::from_millis(300_000)),
            None
        );

        let args = create_args(&strings(&["--agent", AGENT, "--no-browser"])).unwrap();
        let error = wait_for_install(
            &args,
            "created-app",
            true,
            &mut |_, _| panic!("poll after timeout"),
            &mut |_| Ok(()),
            Duration::ZERO,
        )
        .map_err(CliError::from)
        .unwrap_err();
        assert_eq!(error.exit_code(), std::process::ExitCode::from(1));
        let message = error.to_string();
        assert!(message.contains("App is saved") && message.contains("waiting for install"));
        assert!(message.contains("The running vault goes on looking for the installation"));
        assert!(message.contains(&format!(
            "Re-run `ck auth github-app create --agent {AGENT} --continue created-app`"
        )));
    }

    #[test]
    fn github_app_create_says_which_bot_the_new_one_replaces() {
        for (old, line) in [
            (
                json!("fern-bot"),
                "The new bot takes the place of fern-bot.\n",
            ),
            (
                json!("not a\u{1b}[31m slug"),
                "The new bot takes the place of its earlier bot.\n",
            ),
        ] {
            let RouteCommit::Committed(mut reply) = prepared() else {
                unreachable!()
            };
            reply["replaces"] = old;
            let (_, output, result) = exercise_create(
                false,
                false,
                vec![RouteCommit::Committed(reply), completion("created", "")],
            );
            result.unwrap();
            assert!(output.starts_with(line), "{output}");
        }
        let (_, output, _) =
            exercise_create(false, false, vec![prepared(), completion("created", "")]);
        assert!(!output.contains("takes the place"));
    }

    #[test]
    fn github_app_create_stops_before_a_slot_or_a_browser_when_the_vault_refuses() {
        for (code, remedy) in [
            (
                "github_app_agent_exists",
                "then run `ck auth remove --id github_app:<name>`.",
            ),
            (
                "github_identity_conflict",
                "Clear it in Agents and Projects first.",
            ),
            ("gone", "Check the ID and re-run the command."),
            (
                "agent_residence_unknown",
                "Wait a few minutes, then try again.",
            ),
            (
                "identity_replace_unsupported",
                "Run `ck upgrade`, then try again.",
            ),
            (
                "identity_unavailable",
                "Check that the module is running and re-run the command.",
            ),
            ("caller_forbidden", "Check the vault's route configuration."),
            (
                "fleet_unnamed",
                "Run `ck projects log enable`, then try again.",
            ),
            (
                "machine_id_missing",
                "Run `ck module restart claustrum`, then try again.",
            ),
        ] {
            let args = create_args(&strings(&["--agent", AGENT])).unwrap();
            let mut calls = Vec::new();
            let error = run_create(
                args,
                |op| {
                    calls.push(op.op_name());
                    RouteCommit::Refused(format!("{code}/permanent: detail"))
                },
                |_| panic!("must not read the Fonso's name"),
                |_, _| panic!("must not ask GitHub about an installation"),
                || panic!("must not open a callback listener"),
                |_, _| panic!("must not start a browser"),
                || panic!("must not look for the notices record"),
                |line| panic!("nothing happened yet: {line}"),
            )
            .unwrap_err();
            assert_eq!(calls, ["admin.github_app_manifest_prepare"]);
            let message = error.to_string();
            assert!(
                message.contains("Nothing was created at GitHub.") && message.ends_with(remedy),
                "{message}"
            );
        }
    }

    #[test]
    fn github_app_create_stops_before_github_when_the_check_is_refused() {
        for (refusal, exit, sentence) in [
            (
                "approval_unavailable/transient: reason=app_only",
                8,
                "only the Alfonso app can make this change",
            ),
            ("approval_declined/permanent", 7, "approval_declined"),
        ] {
            let args = create_args(&strings(&["--agent", AGENT])).unwrap();
            let mut calls = Vec::new();
            let error = run_create(
                args,
                |op| {
                    calls.push(op.op_name());
                    match op {
                        AdminOpBody::GitHubAppManifestPrepare { .. } => prepared(),
                        _ => RouteCommit::Refused(refusal.into()),
                    }
                },
                |_| Ok("雪".into()),
                |_, _| panic!("must not ask GitHub about an installation"),
                || panic!("must not open a callback listener"),
                |_, _| panic!("must not start a browser"),
                || panic!("must not look for the notices record"),
                |line| panic!("nothing happened yet: {line}"),
            )
            .unwrap_err();
            assert_eq!(
                calls,
                [
                    "admin.github_app_manifest_prepare",
                    "admin.github_app_create_approve"
                ]
            );
            assert_eq!(error.exit_code(), std::process::ExitCode::from(exit));
            let message = error.to_string();
            assert!(message.contains(sentence), "{message}");
            assert!(message.ends_with("\nNothing was created at GitHub."));
        }
    }

    #[test]
    fn github_app_json_create_reaches_approval_without_an_ascii_display_name() {
        let args = create_args(&strings(&["--agent", AGENT, "--json"])).unwrap();
        let mut calls = Vec::new();
        let mut stdout = Vec::new();
        json_lines::run_create(
            &args,
            |op| {
                calls.push(op.op_name());
                match op {
                    AdminOpBody::GitHubAppManifestPrepare { .. } => prepared(),
                    AdminOpBody::GitHubAppCreateApprove { .. } => {
                        RouteCommit::Refused("approval_declined/permanent".into())
                    }
                    _ => panic!("must not create an App after a refusal"),
                }
            },
            |_| Ok("🐙".into()),
            |_, _| panic!("must not ask GitHub about an installation"),
            || panic!("must not look for the notices record"),
            &mut stdout,
        )
        .unwrap_err();
        assert_eq!(
            calls,
            [
                "admin.github_app_manifest_prepare",
                "admin.github_app_create_approve"
            ]
        );
        let line: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(line["event"], "refused");
        assert_eq!(line["code"], "approval_declined");
    }

    #[test]
    fn github_app_create_goes_on_without_an_early_yes_only_where_there_is_none() {
        let early = |reply| approval_id(reply).map_err(|error| CliError::from(error).to_string());
        assert_eq!(
            early(RouteCommit::Committed(json!({"approval_id": null}))),
            Ok(None)
        );
        // A vault from before the early question can't read the op.
        let old = "admin op body not decodable: unknown variant \
                   `admin.github_app_create_approve`, expected one of `admin.status`";
        assert_eq!(early(RouteCommit::Refused(old.into())), Ok(None));
        let other = "admin op body not decodable: unknown variant `another.op`, expected ...";
        assert!(early(RouteCommit::Refused(other.into())).is_err());
        assert!(early(RouteCommit::Committed(json!({}))).is_err());
    }

    #[test]
    fn github_app_create_names_the_app_that_a_late_no_leaves_at_github() {
        let refused = RouteCommit::Refused("approval_declined/permanent".into());
        let (_, _, result) = exercise_create(false, false, vec![prepared(), refused]);
        let error = result.unwrap_err();
        assert_eq!(error.exit_code(), std::process::ExitCode::from(7));
        assert!(error
            .to_string()
            .contains(&format!("Delete the GitHub App named {NAME:?}")));
    }

    /// The status reply of a real vault that holds the notices record in `state`.
    fn status_with_notices_record(state: Option<&str>) -> RouteCommit {
        use credentials_core::{
            admin_approval::ApprovalContext,
            admin_ops,
            key::MasterKey,
            record::{CredentialKind, VaultRecord},
            test_support::TestTempDir,
            EncryptedStore,
        };
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "github-app-notices-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let path = root.join("store.db");
        let db = credentials_core::test_support::open_ready_sqlite(
            &cortexkit_store::StorageDescriptor {
                module_id: credentials_core::MODULE_ID.into(),
                storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: path.to_string_lossy().into_owned(),
                },
            },
        )
        .unwrap();
        EncryptedStore::migrate(&db).unwrap();
        let store = EncryptedStore::open(db, MasterKey::from_bytes([19; 32])).unwrap();
        let record =
            || VaultRecord::new_static(CredentialKind::Opaque, "test", b"key".to_vec(), None);
        store.create("relay:github", &record()).unwrap();
        if let Some(state) = state {
            store.create(NOTICES_RECORD, &record()).unwrap();
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute(
                    "UPDATE credentials SET state = ?1 WHERE credential_id = ?2",
                    [state, NOTICES_RECORD],
                )
                .unwrap();
        }
        RouteCommit::Committed(
            admin_ops::apply(
                &store,
                AdminOpBody::Status { v: 1 },
                "test",
                ApprovalContext::Exempt,
            )
            .unwrap(),
        )
    }

    #[test]
    fn github_app_create_ends_with_the_missing_notices_connection() {
        let hint = [
            "GitHub's notices don't reach this computer yet, so saved-app won't see new comments.",
            "Connect them once: ck account relay connect github-apps",
        ];
        let connected = [
            "GitHub App saved-app is installed.",
            "GitHub identity is recorded in Agents and Projects.",
        ];
        for (status, missing) in [
            (status_with_notices_record(None), true),
            (status_with_notices_record(Some("needs_reauth")), true),
            (status_with_notices_record(Some("retired")), true),
            (status_with_notices_record(Some("active")), false),
            // Without a list from the vault the command claims nothing.
            (RouteCommit::Refused("store_error/transient".into()), false),
        ] {
            let args = create_args(&strings(&["--agent", AGENT, "--no-browser"])).unwrap();
            let mut lines = Vec::new();
            run_create(
                args,
                |_| RouteCommit::Committed(json!({"status": "installed", "slug": "saved-app"})),
                |_| panic!("a rerun must not read the agent's name"),
                |_, _| {
                    Some(RouteCommit::Committed(
                        json!({"status": "installed", "identity_error": null}),
                    ))
                },
                no_paste,
                |_, _| {},
                || notices_reach_this_computer(status),
                |line| lines.push(line.to_owned()),
            )
            .unwrap();
            let expected: Vec<_> = connected
                .into_iter()
                .chain(hint.into_iter().filter(|_| missing))
                .collect();
            assert_eq!(lines, expected);
        }
    }

    #[test]
    fn github_app_rerun_checks_pending_or_installed_app_without_creating() {
        for status in ["pending", "installed"] {
            let args = create_args(&strings(&["--agent", AGENT, "--no-browser"])).unwrap();
            let mut shown = vec![];
            let mut lines = vec![];
            let mut polls = 0;
            run_create(args,
                |op| {
                    assert!(matches!(op, AdminOpBody::GitHubAppManifestPrepare { agent, .. } if agent == AGENT));
                    RouteCommit::Committed(json!({"status": status, "slug": "saved-app"}))
                },
                |_| panic!("a rerun must not read the agent's name"),
                |op, _| {
                    assert!(matches!(op, AdminOpBody::GitHubAppInstallCheck { agent, .. } if agent == AGENT));
                    polls += 1;
                    Some(RouteCommit::Committed(json!({"status": "installed", "identity_error": null})))
                },
                || panic!("must not open a manifest callback listener"),
                |action, url| shown.push((action, url.to_owned())),
                || Some(true),
                |line| lines.push(line.to_owned()),
            ).unwrap();
            assert_eq!(polls, 1);
            if status == "pending" {
                assert_eq!(
                    shown,
                    [(
                        BrowserAction::Show,
                        "https://github.com/apps/saved-app/installations/new".into()
                    )]
                );
                assert!(lines
                    .iter()
                    .any(|line| line.starts_with("Install: https://")));
            } else {
                assert!(shown.is_empty());
            }
            assert!(lines
                .iter()
                .any(|line| line == "GitHub App saved-app is installed."));
        }
    }

    #[test]
    fn github_app_continue_refuses_without_side_effects_if_no_app_matches() {
        for reply in [
            prepared(),
            RouteCommit::Committed(json!({"status": "pending", "slug": "saved-app-extra"})),
            RouteCommit::Committed(json!({"status": "installed", "slug": "other-app"})),
        ] {
            let args =
                create_args(&strings(&["--agent", AGENT, "--continue", "saved-app"])).unwrap();
            let mut commits = vec![];
            let mut lookups = 0;
            let mut polls = 0;
            let mut presentations = 0;
            let mut lines = vec![];
            let mut reply = Some(reply);
            let error = run_create(
                args,
                |op| {
                    commits.push(op.op_name());
                    reply
                        .take()
                        .unwrap_or_else(|| RouteCommit::Refused("not_found/permanent".into()))
                },
                |_| {
                    lookups += 1;
                    Ok("Mira".into())
                },
                |_, _| {
                    polls += 1;
                    None
                },
                || panic!("must not open a manifest callback listener"),
                |_, _| presentations += 1,
                || panic!("must not read the relay connection status"),
                |line| lines.push(line.to_owned()),
            )
            .unwrap_err();
            assert_eq!(commits, ["admin.github_app_manifest_prepare"]);
            assert_eq!((lookups, polls, presentations), (0, 0, 0));
            assert!(lines.is_empty());
            assert_eq!(
                error.to_string(),
                "The vault has no such bot for this Fonso, and nothing was created at GitHub. \
                 Run the command without `--continue` to create a new bot."
            );
        }
    }

    #[test]
    fn github_app_continue_accepts_browser_flags_but_not_new_app_options() {
        let parse = |slug, extra: &[&str]| {
            let mut args = strings(&["--agent", AGENT, "--continue", slug]);
            args.extend(strings(extra));
            create_args(&args)
        };
        for (flags, browser) in [
            (&["--no-browser"][..], BrowserAction::Show),
            (&["--browser", "copy"], BrowserAction::Copy),
        ] {
            let args = parse("saved-app", flags).unwrap();
            assert_eq!(args.continue_slug.as_deref(), Some("saved-app"));
            assert_eq!(args.browser, browser);
        }
        for flags in [&["--org", "acme"][..], &["--name", "Mira"], &["--no-relay"]] {
            for json in [&[][..], &["--json"][..]] {
                let extra: Vec<_> = flags.iter().chain(json).copied().collect();
                assert!(matches!(
                    parse("saved-app", &extra),
                    Err(CliError::Usage(_))
                ));
            }
        }
        for slug in ["", "Saved-App", "saved/app"] {
            assert!(matches!(parse(slug, &[]), Err(CliError::Usage(_))));
            assert!(matches!(parse(slug, &["--json"]), Err(CliError::Usage(_))));
        }
    }

    #[test]
    fn github_app_identity_refusals_explain_what_to_do_without_undoing_install() {
        for (code, guidance) in [
            ("gone", "retired or merged"),
            ("github_identity_conflict", "Nothing was overwritten"),
            ("github_app_agent_exists", "`ck auth remove`"),
            ("agent_held_elsewhere", "no longer lives on this computer"),
            ("invalid_state", "Wait for the move"),
            ("agent_residence_unknown", "Wait a few minutes"),
            ("identity_replace_unsupported", "`ck upgrade`"),
            ("caller_forbidden", "route configuration"),
            ("identity_unavailable", "module is reachable"),
        ] {
            let error = identity_failure(code, "ck auth github-app create --agent agent_x");
            let message = CliError::from(error).to_string();
            assert!(message.contains("App remains installed") && message.contains(guidance));
            assert!(message.contains("retry the identity write"));
        }
    }

    #[test]
    fn github_app_name_does_not_consume_a_relay_switch() {
        let error = create_args(&strings(&["--agent", AGENT, "--name", "--no-relay"]))
            .err()
            .expect("missing name must be refused before any admin call");
        assert!(error.to_string().contains("--name requires a value"));
        assert!(
            create_args(&strings(&["--agent", AGENT, "--name", NAME, "--no-relay"]))
                .unwrap()
                .no_relay
        );
    }

    #[test]
    fn github_app_org_accepts_39_characters_and_refuses_40() {
        assert!(create_args(&strings(&[
            "--agent",
            AGENT,
            "--org",
            &"a".repeat(39),
            "--no-browser"
        ]))
        .is_ok());
        assert!(create_args(&strings(&[
            "--agent",
            AGENT,
            "--org",
            &"a".repeat(40),
            "--no-browser"
        ]))
        .is_err());
        assert!(!valid_org("org/other"));
    }

    #[test]
    fn github_app_cli_posts_a_private_manifest_and_checks_the_loopback_state() {
        let slot = RouteCommit::Committed(
            json!({"slot":"slot", "webhook_url":"https://hooks.cortexkit.io/v1/github/apps/slot/webhook"}),
        );
        let (calls, output, result) = exercise_create(
            false,
            true,
            vec![prepared(), slot, completion("created", "")],
        );
        result.unwrap();
        assert_eq!(
            calls,
            [
                "admin.github_app_manifest_prepare",
                "admin.github_app_create_approve",
                "admin.github_app_relay_slot_open",
                "admin.github_app_create_complete"
            ]
        );
        assert!(output.contains("App id: 9007199254740993"));
        assert!(
            output.contains("Service Connections can now get limited GitHub tokens for this bot.")
        );
        assert!(output.contains("Only select repositories"));

        let (calls, _, result) = exercise_create(true, false, vec![prepared()]);
        assert_eq!(
            calls,
            [
                "admin.github_app_manifest_prepare",
                "admin.github_app_create_approve"
            ]
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("state did not match"));
    }

    #[test]
    fn github_app_cli_creation_requires_policy_token_grant_confirmation() {
        let mut reply = json!({
            "outcome":"created", "slug":"created-app", "app_id":"17",
            "install_url":"https://github.com/apps/created-app/installations/new",
        });
        for granted in [None, Some(false)] {
            match granted {
                Some(granted) => reply["policy_token_granted"] = json!(granted),
                None => {
                    reply
                        .as_object_mut()
                        .unwrap()
                        .remove("policy_token_granted");
                }
            }
            let error = report_creation(reply.clone(), NAME, &mut |_| {
                panic!("an unconfirmed creation must not be reported")
            })
            .map_err(CliError::from)
            .unwrap_err();
            assert!(error.to_string().contains("did not confirm"));
        }
    }

    #[test]
    fn github_app_cli_reconciles_a_lost_reply_without_replaying_the_code_or_advising_deletion() {
        for saved in [true, false] {
            let reconcile = if saved {
                RouteCommit::Committed(json!({"status": "pending", "slug": "saved-app"}))
            } else {
                prepared()
            };
            let (calls, _, result) = exercise_create(
                false,
                false,
                vec![
                    prepared(),
                    RouteCommit::Indeterminate(MARKERS.join(" ")),
                    reconcile,
                ],
            );
            assert_eq!(
                calls,
                [
                    "admin.github_app_manifest_prepare",
                    "admin.github_app_create_approve",
                    "admin.github_app_create_complete",
                    "admin.github_app_manifest_prepare"
                ]
            );
            let error = result.unwrap_err().to_string();
            assert!(!error.to_ascii_lowercase().contains("delete"));
            if saved {
                assert!(
                    error.contains("ck auth list")
                        && error.contains(&format!(
                            "ck auth github-app create --agent {AGENT} --continue saved-app"
                        ))
                );
            } else {
                assert!(error.contains("github_app_conversion_unknown"));
            }
        }
    }

    #[test]
    fn github_app_cli_only_offers_same_slot_retry_for_transient_relay_failure() {
        for cause in [
            "relay_unavailable",
            "relay_reply_invalid",
            "relay_slot_expired",
            "relay_app_mismatch",
            "relay_unavailable_for_account",
            "relay_request_refused",
        ] {
            let (_, _, result) = exercise_create(
                false,
                false,
                vec![prepared(), completion("relay_registration_failed", cause)],
            );
            let error = result.unwrap_err().to_string();
            assert!(error.contains("The App is saved"));
            assert_eq!(
                error.contains("relay-retry --slug created-app"),
                cause == "relay_unavailable"
            );
        }
    }

    #[test]
    fn github_app_cli_uses_fixed_creation_guidance_instead_of_remote_error_text() {
        for code in [
            "github_app_agent_exists",
            "github_app_code_invalid",
            "github_app_conversion_unknown",
            "relay_unavailable",
            "invalid_params",
        ] {
            let (_, _, result) = exercise_create(
                false,
                false,
                vec![
                    prepared(),
                    RouteCommit::Refused(format!("{code}/permanent: {}", MARKERS.join(" "))),
                ],
            );
            assert!(result.unwrap_err().to_string().contains(code));
        }
        for (slug, target) in [
            (json!("created-app"), "with slug created-app"),
            (json!(null), "named"),
        ] {
            let reply = RouteCommit::Committed(json!({
                "outcome":"github_app_unsaved", "slug":slug,
                "cause":MARKERS.join(" "), "ignored":MARKERS,
            }));
            let (_, stdout, result) = exercise_create(false, false, vec![prepared(), reply]);
            assert!(!stdout.contains("Install:"));
            assert!(result.unwrap_err().to_string().contains(target));
        }
    }

    #[test]
    fn github_app_cli_names_the_app_when_completion_could_not_attempt_a_write() {
        for failure in [
            RouteCommit::NoLiveModule(MARKERS.join(" ")),
            RouteCommit::Refused(format!(
                "relay_unavailable/transient: {}",
                MARKERS.join(" ")
            )),
        ] {
            let (calls, _, result) = exercise_create(false, false, vec![prepared(), failure]);
            assert_eq!(
                calls,
                [
                    "admin.github_app_manifest_prepare",
                    "admin.github_app_create_approve",
                    "admin.github_app_create_complete"
                ]
            );
            let error = result.unwrap_err().to_string();
            assert!(error.contains(&format!("{NAME:?}")));
            assert!(error.contains("No vault write was attempted"));
        }
    }

    #[test]
    fn github_app_cli_warns_of_delivery_cutoff_when_hook_update_fails() {
        let error = result(RouteCommit::Refused(
            "github_app_hook_update_failed/transient".into(),
        ))
        .map_err(CliError::from)
        .unwrap_err()
        .to_string();
        assert!(error.contains("10 minutes"));
        assert!(error.contains("now to resume"));
    }

    #[tokio::test]
    async fn github_app_pasted_callback_checks_the_same_state() {
        for matches in [false, true] {
            let (sender, receiver) = tokio::sync::mpsc::channel(1);
            let state = if matches { "expected" } else { "wrong" };
            sender
                .send(Ok(format!("code={CODE}&state={state}")))
                .await
                .unwrap();
            let result = ManifestListener::bind()
                .unwrap()
                .wait("", &json!({}), "expected", receiver.into())
                .await;
            if matches {
                assert!(result.unwrap() == CODE);
            } else {
                assert!(result.unwrap_err().contains("state did not match"));
            }
        }
    }

    #[test]
    fn github_app_cli_warns_about_grace_only_for_a_repeated_put() {
        for repeated_put in [false, true] {
            let mut lines = Vec::new();
            run_maintenance(
                "rotate-webhook-secret",
                "created-app",
                |op| {
                    assert!(matches!(
                        op,
                        AdminOpBody::GitHubAppWebhookRotate { v: 1, .. }
                    ));
                    RouteCommit::Committed(
                        json!({"slug":"created-app", "repeated_put":repeated_put}),
                    )
                },
                |line| lines.push(line.to_owned()),
            )
            .unwrap();
            let output = lines.join("\n");
            assert_eq!(
                output.contains("10 minutes from its first acceptance"),
                repeated_put
            );
            assert_eq!(
                output.contains("does not promise to preserve"),
                repeated_put
            );
        }
    }
}
