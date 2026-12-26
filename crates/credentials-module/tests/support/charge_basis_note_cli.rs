use super::*;
use credentials_core::charge_basis::{CatalogClaim, CatalogCopy, CatalogTimelines};
use serde_json::Value;

const NOTE_FRAGMENT: &str = "CortexKit doesn't know how this key is paid";

fn expected_note(id: &str) -> String {
    format!(
        "CortexKit doesn't know how this key is paid, so its calls don't count toward your spending limits yet.\nIf you pay per use: ck auth set-charge-basis --id {id} --basis metered_api\nIf a plan covers it: ck auth set-charge-basis --id {id} --basis subscription_included"
    )
}

fn run(
    vault: &GrantCliVault,
    peer: Option<&ProviderRoutePeer>,
    args: &[&str],
) -> std::process::Output {
    let mut command = cli();
    isolated_cli::assert_isolated(&command);
    command
        .args(args)
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path);
    if let Some(peer) = peer {
        command.arg("--subc").arg(&peer.connection);
    }
    command.output().unwrap()
}

fn ok_output(output: std::process::Output) -> std::process::Output {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn stderr_text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn note_lines(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .filter(|line| line.contains(NOTE_FRAGMENT))
        .collect()
}

fn assert_note_on_stderr(output: &std::process::Output, id: &str) {
    let stderr = stderr_text(output);
    assert_eq!(
        (
            note_lines(&stderr).len(),
            stderr.matches(&expected_note(id)).count()
        ),
        (1, 1),
        "expected exactly one charge-basis note for {id}; stderr was: {stderr}"
    );
}

fn assert_no_note_on_stderr(output: &std::process::Output) {
    let stderr = stderr_text(output);
    assert!(
        note_lines(&stderr).is_empty(),
        "expected no charge-basis note, stderr was: {stderr}"
    );
}

fn write_trust(vault: &GrantCliVault, state: &str) {
    let trust_dir = vault.root.join("fusiform");
    std::fs::create_dir_all(&trust_dir).unwrap();
    std::fs::write(
        trust_dir.join("catalog-trust.json"),
        serde_json::json!({
            "format": "cortexkit-catalog-trust/v1",
            "state": state,
            "id": "0123456789abcdef0123456789abcdef",
            "since_ms": 0,
            "key_list_seq": 0,
            "reason": "",
        })
        .to_string(),
    )
    .unwrap();
}

/// Save a Model Catalog charge-basis copy before any route peer holds the store,
/// then make it usable to read-only readers through a verified trust file.
fn seed_catalog(
    vault: &GrantCliVault,
    plans: &[(&str, &str, &str)],
    methods: &[(&str, &str, &str)],
    trust_state: Option<&str>,
) {
    {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let claim = |(provider, key, basis): &(&str, &str, &str)| CatalogClaim {
            provider_id: (*provider).to_owned(),
            key: (*key).to_owned(),
            basis: (*basis).to_owned(),
            established_at_ms: 1,
            until_ms: None,
        };
        store
            .save_catalog_copy(&CatalogCopy {
                rates_version: 9,
                trust_id: None,
                fetched_at_ms: 25,
                timelines: CatalogTimelines::new(
                    plans.iter().map(claim).collect(),
                    methods.iter().map(claim).collect(),
                )
                .unwrap(),
            })
            .unwrap();
    }
    if let Some(state) = trust_state {
        write_trust(vault, state);
    }
}

/// Give a test principal read coverage on `category` so `put`'s separate
/// no-covering-grant note stays out of stderr assertions.
fn grant_category_read(vault: &GrantCliVault, category: &str) {
    ok_output(vault.run(&[
        "grant",
        "--principal",
        "reserved:charge-note-test-reader",
        "--selector-kind",
        "category",
        "--selector",
        category,
        "--operation",
        "read",
    ]));
}

fn list_row(vault: &GrantCliVault, peer: Option<&ProviderRoutePeer>, id: &str) -> Value {
    let out = ok_output(run(vault, peer, &["list", "--json"]));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    doc["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("{id} missing from list --json: {doc}"))
        .clone()
}

fn expected_login_stdout(provider_key: &str, id: &str, replace: bool) -> String {
    let row = credentials_core::catalog::API_KEY_PROVIDERS
        .iter()
        .find(|row| row.key == provider_key)
        .unwrap();
    let credentials_core::catalog::KeyValidation::Unvalidated { reason } = &row.validation else {
        panic!("{provider_key} must be an unvalidated test provider");
    };
    format!(
        "This provider has no free check; the key is checked when first used.\nNOTE: storing this API key without checking it: {reason}.\nlogged in and {} {id}\n",
        if replace { "replaced" } else { "stored" }
    )
}

#[test]
fn charge_basis_note_unknown_and_catalog_method_online_and_offline() {
    for online in [false, true] {
        // Catalog rates OpenAI's apikey method only: OpenAI keys are known by
        // catalog method, Tavily keys are unknown.
        let vault = GrantCliVault::new("charge-note-method");
        vault.bootstrap();
        seed_catalog(
            &vault,
            &[],
            &[("openai", "apikey", "metered_api")],
            Some("verified"),
        );
        for category in ["llm-provider", "web-search"] {
            grant_category_read(&vault, category);
        }
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let file = payload_file("charge-basis-note-key-material");

        let known_id = "apikey:openai:note-method";
        let put_known = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", known_id, "--payload-file", &file],
        ));
        assert_eq!(stdout_text(&put_known), format!("created {known_id}\n"));
        assert_no_note_on_stderr(&put_known);
        assert_eq!(
            list_row(&vault, peer.as_ref(), known_id)["charge_basis_source"],
            "method"
        );

        let unknown_put_id = "apikey:tavily:note-put-unknown";
        let put_unknown = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", unknown_put_id, "--payload-file", &file],
        ));
        assert_eq!(
            stdout_text(&put_unknown),
            format!("created {unknown_put_id}\n")
        );
        assert_note_on_stderr(&put_unknown, unknown_put_id);
        assert!(list_row(&vault, peer.as_ref(), unknown_put_id)
            .get("charge_basis")
            .is_none());

        let unknown_login_id = "apikey:tavily:note-login-unknown";
        let login_unknown = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "login",
                "--provider",
                "tavily",
                "--id",
                unknown_login_id,
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&login_unknown),
            expected_login_stdout("tavily", unknown_login_id, false)
        );
        assert_note_on_stderr(&login_unknown, unknown_login_id);
        drop(peer);
    }

    for online in [false, true] {
        // Now Tavily's apikey method IS rated by the catalog: login (API-key way)
        // and put both stay silent and list shows the method source.
        let vault = GrantCliVault::new("charge-note-login-method");
        vault.bootstrap();
        seed_catalog(
            &vault,
            &[],
            &[("tavily", "apikey", "subscription_included")],
            Some("verified"),
        );
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let file = payload_file("charge-basis-note-key-material");

        let login_id = "apikey:tavily:note-login-known";
        let login_known = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "login",
                "--provider",
                "tavily",
                "--id",
                login_id,
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&login_known),
            expected_login_stdout("tavily", login_id, false)
        );
        assert_no_note_on_stderr(&login_known);
        let row = list_row(&vault, peer.as_ref(), login_id);
        assert_eq!(row["charge_basis_source"], "method");
        assert_eq!(row["charge_basis"], "subscription_included");

        let put_id = "apikey:tavily:note-put-known";
        let put_known = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", put_id, "--payload-file", &file],
        ));
        assert_eq!(stdout_text(&put_known), format!("created {put_id}\n"));
        assert_no_note_on_stderr(&put_known);
        drop(peer);
    }
}

#[test]
fn charge_basis_note_known_by_plan_and_replace_override_online_and_offline() {
    for online in [false, true] {
        // Only a plan claim for Tavily's "plus" tier: no method claim, so an
        // unset key starts unknown and the plan alone explains its basis.
        let vault = GrantCliVault::new("charge-note-plan");
        vault.bootstrap();
        seed_catalog(
            &vault,
            &[("tavily", "plus", "subscription_included")],
            &[],
            Some("verified"),
        );
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let file = payload_file("charge-basis-note-key-material");

        let plan_id = "apikey:tavily:note-plan";
        let initial = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", plan_id, "--payload-file", &file],
        ));
        assert_note_on_stderr(&initial, plan_id);

        ok_output(run(
            &vault,
            peer.as_ref(),
            &["set-plan", "--id", plan_id, "--tier", "plus"],
        ));
        assert_eq!(
            list_row(&vault, peer.as_ref(), plan_id)["charge_basis_source"],
            "plan"
        );

        // login --replace and put --replace on a key whose plan now rates it.
        let relogin = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "login",
                "--provider",
                "tavily",
                "--id",
                plan_id,
                "--replace",
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&relogin),
            expected_login_stdout("tavily", plan_id, true)
        );
        assert_no_note_on_stderr(&relogin);

        let re_put = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", plan_id, "--replace", "--payload-file", &file],
        ));
        assert_eq!(
            stdout_text(&re_put),
            format!("replaced {plan_id} (unconditional)\n")
        );
        assert_no_note_on_stderr(&re_put);

        // Override case: unknown at create, then overridden, then replaced by
        // both put and login without prompting.
        let override_id = "apikey:tavily:note-override";
        let initial_override = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", override_id, "--payload-file", &file],
        ));
        assert_note_on_stderr(&initial_override, override_id);

        ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "set-charge-basis",
                "--id",
                override_id,
                "--basis",
                "metered_api",
                "--allowance",
                "1000",
                "--unit",
                "request",
            ],
        ));
        // A new key under the same id keeps how it is paid for, free amount included.
        let payment = || {
            let row = list_row(&vault, peer.as_ref(), override_id);
            [
                row["incarnation"].clone(),
                row["charge_basis"].clone(),
                row["charge_basis_source"].clone(),
                row["charge_allowance"]["amount"].clone(),
                row["charge_allowance"]["unit"].clone(),
            ]
        };
        let paid = payment();
        assert_eq!(paid[1..], ["metered_api", "override", "1000", "request"]);

        let re_put = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "put",
                "--id",
                override_id,
                "--replace",
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&re_put),
            format!("replaced {override_id} (unconditional)\n")
        );
        assert_no_note_on_stderr(&re_put);
        assert_eq!(payment(), paid);

        let relogin = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "login",
                "--provider",
                "tavily",
                "--id",
                override_id,
                "--replace",
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&relogin),
            expected_login_stdout("tavily", override_id, true)
        );
        assert_no_note_on_stderr(&relogin);
        assert_eq!(payment(), paid);
        drop(peer);
    }
}

#[test]
fn charge_basis_note_absent_without_usable_catalog_copy_online_and_offline() {
    for online in [false, true] {
        // Brand-new vault: Model Catalog has never been read (no copy row), even
        // with a verified trust file present.
        let vault = GrantCliVault::new("charge-note-no-copy");
        vault.bootstrap();
        write_trust(&vault, "verified");
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let file = payload_file("charge-basis-note-key-material");

        let put_id = "apikey:tavily:no-copy-put";
        let put = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", put_id, "--payload-file", &file],
        ));
        assert_eq!(stdout_text(&put), format!("created {put_id}\n"));
        assert_no_note_on_stderr(&put);
        assert!(list_row(&vault, peer.as_ref(), put_id)
            .get("charge_basis")
            .is_none());

        let login_id = "apikey:tavily:no-copy-login";
        let login = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "login",
                "--provider",
                "tavily",
                "--id",
                login_id,
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&login),
            expected_login_stdout("tavily", login_id, false)
        );
        assert_no_note_on_stderr(&login);
        drop(peer);

        // Saved copy that trust has withdrawn is not a usable catalog: silence.
        let withdrawn = GrantCliVault::new("charge-note-withdrawn");
        withdrawn.bootstrap();
        seed_catalog(
            &withdrawn,
            &[],
            &[("openai", "apikey", "metered_api")],
            Some("withdrawn"),
        );
        let peer = online.then(|| ProviderRoutePeer::start(&withdrawn));
        let out = ok_output(run(
            &withdrawn,
            peer.as_ref(),
            &[
                "put",
                "--id",
                "apikey:tavily:withdrawn",
                "--payload-file",
                &file,
            ],
        ));
        assert_no_note_on_stderr(&out);
        drop(peer);
    }
}

#[test]
fn charge_basis_note_skips_connectors_and_non_api_key_kinds_online_and_offline() {
    for online in [false, true] {
        let vault = GrantCliVault::new("charge-note-connectors");
        vault.bootstrap();
        seed_catalog(
            &vault,
            &[],
            &[("openai", "apikey", "metered_api")],
            Some("verified"),
        );
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let file = payload_file("charge-basis-note-key-material");

        // PagerDuty costs nothing per model call; its category is `connector`.
        let pagerduty_put = ok_output(run(
            &vault,
            peer.as_ref(),
            &["put", "--id", "apikey:pagerduty", "--payload-file", &file],
        ));
        assert_eq!(
            stdout_text(&pagerduty_put),
            "created apikey:pagerduty\n".to_owned()
        );
        assert_no_note_on_stderr(&pagerduty_put);

        let pagerduty_login = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "login",
                "--provider",
                "pagerduty",
                "--id",
                "apikey:pagerduty:work",
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&pagerduty_login),
            expected_login_stdout("pagerduty", "apikey:pagerduty:work", false)
        );
        assert_no_note_on_stderr(&pagerduty_login);

        // An opaque secret forced into a metered category is still not an
        // `api_key` record and `set-charge-basis` would refuse it.
        let opaque_put = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "put",
                "--id",
                "opaque:charge-note:secret",
                "--kind",
                "opaque",
                "--category",
                "web-search",
                "--payload-file",
                &file,
            ],
        ));
        assert_eq!(
            stdout_text(&opaque_put),
            "created opaque:charge-note:secret\n".to_owned()
        );
        assert_no_note_on_stderr(&opaque_put);
        drop(peer);
    }
}

#[test]
fn company_gateway_charge_basis_note_eligibility_online_and_offline() {
    for online in [false, true] {
        let vault = GrantCliVault::new("charge-note-gateway");
        vault.bootstrap();
        seed_catalog(
            &vault,
            &[],
            &[("openai", "apikey", "metered_api")],
            Some("verified"),
        );
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let file = payload_file("charge-basis-note-key-material");

        // set-charge-basis allows gateways (charge_basis_target), and lists have
        // no charge basis for an override-less gateway, so the note names the
        // working command and leaves stdout alone.
        let unknown_gw = "apikey:openai-gw-note";
        let put = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "put",
                "--id",
                unknown_gw,
                "--payload-file",
                &file,
                "--gateway-base-url",
                "http://localhost:4000/v1",
                "--gateway-auth-header",
                "Authorization",
                "--gateway-auth-scheme",
                "bearer",
                "--provider-id",
                "openai-gw-note",
            ],
        ));
        assert_eq!(stdout_text(&put), format!("created {unknown_gw}\n"));
        assert_eq!(
            stderr_text(&put),
            format!("{}\n", expected_note(unknown_gw))
        );
        assert!(list_row(&vault, peer.as_ref(), unknown_gw)
            .get("charge_basis")
            .is_none());

        // The exact command from the note works on that gateway.
        let set = ok_output(run(
            &vault,
            peer.as_ref(),
            &[
                "set-charge-basis",
                "--id",
                unknown_gw,
                "--basis",
                "metered_api",
            ],
        ));
        assert_eq!(stdout_text(&set), format!("{unknown_gw}  metered_api\n"));
        let row = list_row(&vault, peer.as_ref(), unknown_gw);
        assert_eq!(row["charge_basis"], "metered_api");
        assert_eq!(row["charge_basis_source"], "override");
        drop(peer);
    }
}
