use std::sync::{Arc, Mutex};

use credentials_core::admin_auth::{generate_admin_nonce, AdminMacKey, TranscriptParts};
use credentials_core::enrollment::decode_lower_hex_32;
use credentials_core::resolver::{self, KeySource, ResolverConfig};
use credentials_core::test_support::secret_page;
use serde_json::{json, Value};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{read_frame, write_frame};

use super::{
    add_flow_grant, agent_secret_listing, cli, material_file, open_leased_store, GrantCliVault,
    HANG_GUARD,
};
use super::{common::route_daemon::spawn_route_server_for, isolated_cli};

const SECRET: &str = "deploy-key";
const FLOW_GRANT: &str = "04040404040404040404040404040404";
const LAPTOP: &str = "fed-computer:2222bbbb2222bbbb2222bbbb2222bbbb";
const STUDIO: &str = "fed-computer:3333cccc3333cccc3333cccc3333cccc";
const MATERIAL: &str = "fleet-listing-synthetic-material-canary";

fn desktop_cases() -> Value {
    serde_json::from_str(include_str!("../fixtures/secrets-page-fleet-v1/cases.json")).unwrap()
}

fn seed_vault(tag: &str, cases: &Value) -> GrantCliVault {
    let vault = GrantCliVault::new(tag);
    vault.bootstrap();
    let material = material_file(&vault.root, 0o600, MATERIAL);
    let secret = &cases["fleet_own_grants"]["desktop"]["reply"]["result"]["secrets"][0];
    assert_eq!(secret["name"], SECRET);
    let put = vault.run(&[
        "secret",
        "put",
        SECRET,
        "--kind",
        "api-key",
        "--host",
        secret["host"].as_str().unwrap(),
        "--path-prefix",
        secret["path_prefix"].as_str().unwrap(),
        "--material-file",
        material.to_str().unwrap(),
    ]);
    let (stdout, stderr) = checked_text(&put);
    assert!(put.status.success(), "secret put: {stdout}{stderr}");
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    secret_page::switched(&store, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true);
    vault
}

fn checked_text(out: &std::process::Output) -> (&str, &str) {
    let stdout = std::str::from_utf8(&out.stdout).unwrap();
    let stderr = std::str::from_utf8(&out.stderr).unwrap();
    let encoded =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, MATERIAL);
    for text in [stdout, stderr] {
        assert!(
            !text.contains(MATERIAL) && !text.contains(&encoded),
            "CLI output revealed secret material"
        );
    }
    (stdout, stderr)
}

fn desktop_reply(vault: &GrantCliVault, cases: &Value, case: &str) -> Value {
    let desktop = &cases[case]["desktop"];
    assert_eq!(
        desktop["request"],
        json!({"method":"secret.list","params":{}})
    );
    let mut reply = desktop["reply"].clone();
    // Keep the Desktop reply's envelope and grants intact. The genuine put in this
    // test generates its own incarnation, so name and incarnation must agree.
    let local = agent_secret_listing(&vault.data_dir);
    let incarnation = &local
        .secrets
        .iter()
        .find(|row| row.name == SECRET)
        .unwrap()
        .incarnation;
    let row = reply["result"]["secrets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["name"] == SECRET)
        .unwrap();
    row["incarnation"] = json!(incarnation);
    reply
}

fn list_online(vault: &GrantCliVault, verb: &str, reply: Value) -> std::process::Output {
    // The operator route uses the Desktop's complete result envelope, not another
    // object nested inside an admin result.
    admin_online(
        vault,
        &["secret", verb],
        json!({"op":"secret.list","v":1}),
        Some((FrameType::Response, reply)),
    )
}

fn admin_online(
    vault: &GrantCliVault,
    args: &[&str],
    expected: Value,
    reply: Option<(FrameType, Value)>,
) -> std::process::Output {
    admin_online_with_stdout(vault, args, expected, reply, std::process::Stdio::piped())
}

fn admin_online_with_stdout(
    vault: &GrantCliVault,
    args: &[&str],
    expected: Value,
    reply: Option<(FrameType, Value)>,
    stdout: std::process::Stdio,
) -> std::process::Output {
    admin_script(
        vault,
        args,
        vec![(expected, reply)],
        std::process::Stdio::null(),
        stdout,
    )
}

fn admin_script(
    vault: &GrantCliVault,
    args: &[&str],
    steps: Vec<(Value, Option<(FrameType, Value)>)>,
    stdin: std::process::Stdio,
    stdout: std::process::Stdio,
) -> std::process::Output {
    let key = resolver::resolve(
        &ResolverConfig {
            data_dir: vault.data_dir.clone(),
            source: KeySource::OperatorPath {
                path: vault.key_path.clone(),
            },
        },
        None,
    )
    .unwrap();
    let mac = Arc::new(AdminMacKey::derive(&key));
    let key_id = key.key_id();
    let vault_id = credentials_core::vault_id_for(&vault.data_dir).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    let count = steps.len();
    let mut steps = steps.into_iter();
    let peer = spawn_route_server_for(&vault.root, count, move |mut stream| {
        let mac = Arc::clone(&mac);
        let recorded = Arc::clone(&recorded);
        let (expected, reply) = steps.next().unwrap();
        async move {
            let mut nonce = None;
            loop {
                let Some(frame) = tokio::time::timeout(HANG_GUARD, read_frame(&mut stream))
                    .await
                    .expect("CLI route stopped responding")
                    .expect("read CLI route")
                else {
                    break;
                };
                let body: Value = serde_json::from_slice(&frame.body).unwrap();
                let (ty, response) = match (body["op"].as_str(), body["method"].as_str()) {
                    (Some("catalog.list"), _) => (
                        FrameType::Response,
                        json!({"modules":[{"module_id":credentials_core::MODULE_ID}]}),
                    ),
                    (Some("route.open"), _) => {
                        assert_eq!(body["target"]["module_id"], credentials_core::MODULE_ID);
                        (
                            FrameType::Response,
                            json!({"route_channel":7,"route_epoch":3}),
                        )
                    }
                    (_, Some("admin.challenge")) => {
                        assert_eq!((frame.header.channel, frame.header.epoch), (7, 3));
                        let fresh = generate_admin_nonce().unwrap();
                        nonce = Some(fresh);
                        recorded.lock().unwrap().push("admin.challenge");
                        (
                            FrameType::Response,
                            json!({"result": {
                                "nonce_hex": hex(&fresh), "key_id_hex": key_id.to_hex(),
                                "vault_id_hex": hex(&vault_id),
                            }}),
                        )
                    }
                    (_, Some("admin.op")) => {
                        assert_eq!((frame.header.channel, frame.header.epoch), (7, 3));
                        let signed = body["params"]["op_body"].as_str().unwrap();
                        let tag = decode_lower_hex_32(body["params"]["tag_hex"].as_str().unwrap())
                            .unwrap();
                        assert!(mac.verify(
                            &TranscriptParts {
                                vault_id: &vault_id,
                                key_id,
                                nonce: &nonce.take().expect("admin.op follows its challenge"),
                                op_body: signed.as_bytes(),
                            },
                            &tag,
                        ));
                        let mut op: Value = serde_json::from_str(signed).unwrap();
                        if expected["op"] == "admin.secret_edit" {
                            let edit_id = op.as_object_mut().unwrap().remove("edit_id").unwrap();
                            let id = edit_id.as_str().unwrap();
                            assert_eq!(id.len(), 26);
                            assert!(matches!(id.as_bytes()[0], b'0'..=b'7'));
                            assert!(id
                                .bytes()
                                .all(|c| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&c)));
                        }
                        assert_eq!(op, expected);
                        recorded.lock().unwrap().push("admin.op");
                        let Some(reply) = &reply else { break };
                        reply.clone()
                    }
                    _ => panic!("expected a vault route and its signed operator request"),
                };
                let response = Frame::build(
                    ty,
                    Flags::new(false, Priority::Passive, false),
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    serde_json::to_vec(&response).unwrap(),
                )
                .unwrap();
                write_frame(&mut stream, &response).await.unwrap();
            }
        }
    });
    let mut command = cli();
    isolated_cli::assert_isolated(&command);
    let out = command
        .stdin(stdin)
        .stdout(stdout)
        .args(args)
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .arg("--subc")
        .arg(&peer.connection)
        .output()
        .unwrap();
    drop(peer);
    let (stdout, stderr) = checked_text(&out);
    assert_eq!(
        *seen.lock().unwrap(),
        ["admin.challenge", "admin.op"].repeat(count),
        "{args:?} did not send the expected authenticated requests:\n{stdout}{stderr}"
    );
    out
}

#[test]
fn secret_edit_cli_reads_the_reviewed_row_sends_the_edit_and_prints_current_rules() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    let vault = GrantCliVault::new("secret-edit-route");
    vault.bootstrap();
    let item = "00000000000000000000000000000019";
    let incarnation = "00000000000000000000000000000031";
    let row = json!({
        "name":SECRET, "kind":"agent_api_key", "state":"active", "incarnation":incarnation,
        "revision":16, "location":"authorization_bearer", "rules":[
            {"host":"api.example.test", "path_prefix":""}, {"host":"api.example.test", "path_prefix":"/old"}
        ], "sync":{"items":[{"item_id":item, "version":20, "owner":"fixture", "created_at_ms":1, "in_use":true}]},
    });
    let mut next = row.clone();
    next["revision"] = json!(17);
    next["rules"][1]["path_prefix"] = json!("/new");
    let list = json!({"op":"secret.list", "v":1});
    let result = |value| Some((FrameType::Response, json!({"result":value})));
    let value = "synthetic-edit-route-only-value";
    let material = SecretMaterial::ApiKey(value.as_bytes().to_vec().into());
    let key_file = material_file(&vault.root, 0o600, &format!("{value}\n"));
    let stdin = std::fs::File::open(key_file).unwrap().into();
    let out = admin_script(
        &vault,
        &[
            "secret",
            "edit",
            "--name",
            SECRET,
            "--remove-host",
            "api.example.test/old",
            "--add-host",
            "api.example.test/new",
            "--new-value",
        ],
        vec![
            (list.clone(), result(json!({"secrets":[row]}))),
            (
                json!({"op":"admin.secret_edit", "v":1, "name":SECRET, "incarnation":incarnation,
                    "revision":16, "items":[{"item_id":item, "version":20}],
                    "scope":{"rules":[{"host":"api.example.test"},{"host":"api.example.test","path_prefix":"/new"}]},
                    "material_b64url":URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
                }),
                result(json!({"status":"edited", "incarnation":incarnation, "revision":17})),
            ),
            (list, result(json!({"secrets":[next]}))),
        ],
        stdin,
        std::process::Stdio::piped(),
    );
    let (stdout, stderr) = checked_text(&out);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        stdout,
        "secret deploy-key:\n  rule=api.example.test (every path)\n  rule=api.example.test/new\n"
    );
    assert!(!stdout.contains(value) && !stderr.contains(value));
    assert_eq!(stderr, "API key: ");
}

#[test]
fn secret_edit_cli_refuses_a_partial_or_annotated_removal_before_prompting() {
    let vault = GrantCliVault::new("secret-edit-invalid-removal");
    vault.bootstrap();
    let list = json!({"result":{"secrets":[{
        "name":SECRET, "kind":"agent_api_key", "state":"active",
        "incarnation":"00000000000000000000000000000031", "revision":16,
        "location":"authorization_bearer", "rules":[
            {"host":"api.example.test", "path_prefix":"/one"},
            {"host":"api.example.test", "path_prefix":"/two"}
        ]
    }]}});
    for (tail, expected) in [
        (&[][..], "must name exactly one whole listed rule"),
        (&["(every", "path)"][..], "leave out '(every path)'"),
    ] {
        let mut args = vec![
            "secret",
            "edit",
            "--name",
            SECRET,
            "--new-value",
            "--remove-host",
            "api.example.test",
        ];
        args.extend_from_slice(tail);
        let out = admin_online(
            &vault,
            &args,
            json!({"op":"secret.list","v":1}),
            Some((FrameType::Response, list.clone())),
        );
        let (stdout, stderr) = checked_text(&out);
        assert!(!out.status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains(expected), "{stderr}");
        assert!(
            stderr.contains("rule=api.example.test/one\nrule=api.example.test/two"),
            "{stderr}"
        );
        assert!(!stderr.contains("API key:"), "{stderr}");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn assert_no_empty_claim(stdout: &str, stderr: &str) {
    for text in [stdout, stderr] {
        let text = text.to_ascii_lowercase();
        assert!(
            !text.contains("no fonso secret grants")
                && !text.contains("no secret permissions")
                && !text.contains("no permissions"),
            "CLI claimed the permissions were empty:\n{text}"
        );
    }
}

fn grant_row<'a>(stdout: &'a str, id: &str, holder: &str, state: &str) -> &'a str {
    let rows: Vec<_> = stdout
        .lines()
        .filter(|line| line.split_whitespace().any(|field| field == id))
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "expected exactly one row for {id}:\n{stdout}"
    );
    let row = rows[0];
    assert!(row.contains(holder), "wrong holder for {id}: {row}");
    assert!(
        row.split_whitespace().any(|field| field == state),
        "wrong state for {id}: {row}"
    );
    row
}

fn assert_local_metadata(stdout: &str) {
    assert!(
        stdout.lines().any(|line| {
            line.starts_with("deploy-key agent_api_key active ")
                && line.contains("rule=api.example.test/v1")
                && line.contains("location=authorization_bearer")
        }),
        "secret list dropped local metadata:\n{stdout}"
    );
}

fn check_desktop_permissions(verb: &str) {
    use credentials_core::agent_secret::{
        LocalProgram, LocalProgramTarget, LocalProgramUse, SecretScope,
    };
    let cases = desktop_cases();
    let vault = seed_vault(verb, &cases);
    // The local page also lists the password used by sudo. Match both local
    // incarnations, but never add a local item for a remote-only permission.
    let sudo = &cases["fleet_own_grants"]["desktop"]["reply"]["result"]["secrets"][1];
    secret_page::agent_secret(
        &open_leased_store(&vault.data_dir, &vault.key_path),
        sudo["name"].as_str().unwrap(),
        sudo["incarnation"].as_str().unwrap(),
        &SecretScope::LocalProgram {
            program: LocalProgram::Sudo,
            r#use: LocalProgramUse::SudoPassword,
            targets: vec![LocalProgramTarget::Sudo {
                user: "root".into(),
            }],
        },
    );
    // The local table still has an old flow row with the live flow's grant id.
    // The fleet listing must show the live holder once, not append the old row.
    add_flow_grant(&vault.data_dir, FLOW_GRANT, SECRET, "stale-install");
    let own = list_online(
        &vault,
        verb,
        desktop_reply(&vault, &cases, "fleet_own_grants"),
    );
    let (stdout, stderr) = checked_text(&own);
    assert!(own.status.success(), "secret {verb}: {stderr}");
    assert_no_empty_claim(stdout, stderr);
    if verb == "list" {
        assert_local_metadata(stdout);
    }
    assert!(!stdout.contains("stale-install"), "{stdout}");
    for (id, holder) in [
        ("01010101010101010101010101010101", "agent_head"),
        ("02020202020202020202020202020202", "agent_lead"),
        ("03030303030303030303030303030303", "agent_quick"),
        ("01JFWD00000000000000001NCE", "agent_head"),
        ("01JFWD0000000000000000SESS", "agent_head"),
        (FLOW_GRANT, "flow:nightly-deploy@3/install-1"),
    ] {
        let row = grant_row(stdout, id, holder, "state=live");
        assert!(
            !row.contains("computer="),
            "local grant attributed to another computer: {row}"
        );
        if verb == "grants" {
            assert!(row.contains("secret|deploy-key"), "wrong subject: {row}");
        } else {
            let local_rows = stdout
                .lines()
                .skip_while(|line| !line.starts_with("deploy-key agent_api_key active "))
                .skip(1)
                .take_while(|line| line.starts_with(' '));
            assert!(
                local_rows.into_iter().any(|line| line == row),
                "wrong subject: {row}\n{stdout}"
            );
        }
    }

    assert!(grant_row(
        stdout,
        "01JFWD0000000000000000R00T",
        "agent_head",
        "state=live"
    )
    .contains("sudo_password"));
    assert!(grant_row(
        stdout,
        "01JFWD00000000000000000SSH",
        "agent_head",
        "state=live"
    )
    .contains("ssh_sign"));
    assert!(grant_row(
        stdout,
        "02020202020202020202020202020202",
        "agent_lead",
        "state=live"
    )
    .contains("agent_and_workers"));
    assert!(grant_row(
        stdout,
        FLOW_GRANT,
        "flow:nightly-deploy@3/install-1",
        "state=live"
    )
    .contains("methods=GET,POST"));

    if verb == "list" {
        let mut reply = desktop_reply(&vault, &cases, "fleet_own_grants");
        reply["result"]["shown_grants"] = shown_page()["result"]["shown_grants"].clone();
        open_leased_store(&vault.data_dir, &vault.key_path)
            .record_computer_names(&[(STUDIO.to_owned(), "Linden".to_owned())].into())
            .unwrap();
        let out = list_online(&vault, verb, reply);
        let (stdout, stderr) = checked_text(&out);
        assert!(out.status.success(), "{stderr}");
        let hint = "  also allowed on Linden, see the end of this list";
        let start = stdout.find("deploy-key agent_api_key active ").unwrap();
        let hint_at = stdout.find(hint).expect(stdout);
        let reports = stdout.find("Remote report:").expect(stdout);
        assert!(start < hint_at && hint_at < reports, "{stdout}");
        assert_eq!(stdout.matches(hint).count(), 1, "{stdout}");
    }
    drop(vault);

    let vault = seed_vault(&format!("remote-{verb}"), &cases);
    add_flow_grant(&vault.data_dir, FLOW_GRANT, SECRET, "stale-install");
    const REMOVING_GRANT: &str = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
    for (case, state, pending) in [
        ("copy_removal_pending", "state=live", true),
        ("copy_removed", "state=removed", false),
    ] {
        let out = list_online(&vault, verb, desktop_reply(&vault, &cases, case));
        let (stdout, stderr) = checked_text(&out);
        assert!(out.status.success(), "secret {verb} ({case}): {stderr}");
        let row = grant_row(stdout, REMOVING_GRANT, "agent_build", state);
        assert!(row.contains(&format!("computer={LAPTOP}")), "{row}");
        assert_eq!(row.contains("removing=true"), pending, "{row}");
        if !pending {
            assert!(
                !row.contains("state=live"),
                "removed grant still reported live: {row}"
            );
            assert!(
                !stdout.contains(FLOW_GRANT),
                "an unrelated local row leaked into the view: {stdout}"
            );
        }
    }

    let out = list_online(
        &vault,
        verb,
        desktop_reply(&vault, &cases, "copy_secret_missing_here"),
    );
    let (stdout, stderr) = checked_text(&out);
    assert!(out.status.success(), "secret {verb}: {stderr}");
    // These are separate computer grants for the same holder; one of the secrets
    // does not exist in this vault's local metadata at all.
    for (id, computer, subject) in [
        ("0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f", LAPTOP, SECRET),
        (
            "0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e",
            STUDIO,
            "studio-only-key",
        ),
    ] {
        let row = grant_row(stdout, id, "agent_build", "state=unconfirmed");
        assert!(
            row.contains(&format!("computer={computer}")),
            "wrong computer: {row}"
        );
        assert!(row.contains(subject), "wrong subject: {row}");
        assert!(
            !row.contains("state=live"),
            "unconfirmed grant reported live: {row}"
        );
    }
    open_leased_store(&vault.data_dir, &vault.key_path)
        .record_computer_names(&[(LAPTOP.to_owned(), "Linden".to_owned())].into())
        .unwrap();
    let out = list_online(
        &vault,
        verb,
        desktop_reply(&vault, &cases, "copy_secret_missing_here"),
    );
    let (stdout, stderr) = checked_text(&out);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stdout.contains(&format!("computer={LAPTOP} (Linden)")),
        "{stdout}"
    );
    assert!(stdout.contains(&format!("computer={STUDIO} ")), "{stdout}");
}

#[test]
fn list_matches_the_running_vaults_secrets_page() {
    check_desktop_permissions("list");
}

#[test]
fn grants_matches_the_running_vaults_secrets_page() {
    check_desktop_permissions("grants");
}

#[test]
fn a_fleet_vault_without_a_daemon_does_not_claim_to_know_its_permissions() {
    let vault = seed_vault("fleet-listing-offline", &desktop_cases());
    let list = vault.run(&["secret", "list"]);
    let grants = vault.run(&["secret", "grants"]);
    let (stdout, stderr) = checked_text(&grants);
    assert!(
        !grants.status.success(),
        "secret grants succeeded without the running fleet vault:\n{stdout}{stderr}"
    );
    for (verb, out) in [("list", &list), ("grants", &grants)] {
        let (stdout, stderr) = checked_text(out);
        assert_no_empty_claim(stdout, stderr);
        let warning = stderr.to_ascii_lowercase();
        assert!(
            warning.contains("permissions") && warning.contains("cannot be shown"),
            "secret {verb} did not explain unavailable fleet permissions on stderr:\n{stdout}{stderr}"
        );
    }
    assert!(list.status.success());
    assert_local_metadata(checked_text(&list).0);
}

#[test]
fn live_fleet_catch_up_does_not_mean_no_permissions() {
    let cases = desktop_cases();
    let vault = seed_vault("fleet-listing-catching-up", &cases);
    for verb in ["list", "grants"] {
        let out = list_online(
            &vault,
            verb,
            desktop_reply(&vault, &cases, "catch_up_incomplete"),
        );
        let (stdout, stderr) = checked_text(&out);
        assert_no_empty_claim(stdout, stderr);
        let warning = stderr.to_ascii_lowercase();
        assert!(
            warning.contains("catch-up") || warning.contains("catching up"),
            "secret {verb} did not explain incomplete catch-up on stderr:\n{stdout}{stderr}"
        );
        if verb == "list" {
            assert!(out.status.success(), "secret {verb}: {stderr}");
            assert_local_metadata(stdout);
        } else {
            assert!(!out.status.success());
        }
    }
}

const SHOWN_ID: &str = "0102030405060708090a0b0c0d0e0f10";
const SHOWN_DIGEST: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const REMOVING_ID: &str = "abbaabbaabbaabbaabbaabbaabbaabba";
const REMOVING_DIGEST: &str = "cddccddccddccddccddccddccddccddccddccddccddccddccddccddccddccddc";

fn shown_reference() -> String {
    let fingerprint = STUDIO.strip_prefix("fed-computer:").unwrap();
    format!("shown:{fingerprint}:{SHOWN_ID}:{SHOWN_DIGEST}")
}

fn terminal_samples() -> Value {
    serde_json::from_str(include_str!("../fixtures/shown-grants-v1/terminal.json")).unwrap()
}

fn shown_page() -> Value {
    json!({"result": {
        "mode": "fleet", "catch_up": {"complete": true}, "secrets": [], "ssh_keys": [],
        "shown_grants": [
            {"computer": LAPTOP, "name": "build-key", "can_revoke": false,
             "grant": {"grant_id": REMOVING_ID, "record_digest": REMOVING_DIGEST,
                       "holder": {"kind": "agent", "agent_id": "build-agent", "workers": false},
                       "duration": "always", "state": "live", "removing": true}},
            {"computer": STUDIO, "name": "deploy-key", "can_revoke": true,
             "grant": {"grant_id": SHOWN_ID, "record_digest": SHOWN_DIGEST,
                       "holder": {"kind": "flow", "flow_id": "deploy", "version": 2,
                                  "install_id": "studio-install"},
                       "duration": "version", "methods": ["GET"], "state": "live"}}
        ]
    }})
}

#[test]
fn remote_permission_names_are_shown_for_both_verbs_and_revocation() {
    let vault = GrantCliVault::new("shown-computer-names");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    store
        .record_computer_names(
            &[
                (LAPTOP.to_owned(), "Linden".to_owned()),
                (STUDIO.to_owned(), "Linden".to_owned()),
            ]
            .into(),
        )
        .unwrap();
    drop(store);
    let mut page = shown_page();
    page["result"]["shown_grants"][0]["grant"]["removing_since_ms"] = json!(1_700_000_000_000_i64);
    for verb in ["list", "grants"] {
        let out = list_online(&vault, verb, page.clone());
        let (stdout, stderr) = checked_text(&out);
        assert!(out.status.success(), "{stderr}");
        assert!(
            stdout.contains(&format!("computer={LAPTOP} (Linden)")),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("computer={STUDIO} (Linden)")),
            "{stdout}"
        );
        assert!(
            stdout.contains("Revoking… waiting for Linden (since"),
            "{stdout}"
        );
        assert!(stdout.contains(&shown_reference()), "{stdout}");
    }
    let reference = shown_reference();
    let request = json!({"op":"admin.secret_revoke_grant", "v":2,
        "shown":{"grant_id":SHOWN_ID, "computer":STUDIO, "record_digest":SHOWN_DIGEST}});
    let out = admin_online(
        &vault,
        &["secret", "revoke", "--grant-id", &reference],
        request,
        Some((FrameType::Response, json!({"result":{"outcome":"revoked"}}))),
    );
    let (stdout, stderr) = checked_text(&out);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        stdout,
        "Revocation has started. Access may still work on Linden.\n"
    );
}

#[test]
fn remote_permission_reports_keep_success_when_the_reader_has_gone() {
    let vault = GrantCliVault::new("closed-shown-reports");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    secret_page::switched(&store, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true);
    drop(store);
    for verb in ["list", "grants"] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = admin_online_with_stdout(
            &vault,
            &["secret", verb],
            json!({"op":"secret.list","v":1}),
            Some((FrameType::Response, shown_page())),
            writer.into(),
        );
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "{verb}: {out:?}"
        );
    }
}

#[test]
fn both_secret_list_commands_print_remote_reports_and_only_one_revocation_reference() {
    let vault = GrantCliVault::new("shown-only-remote-reports");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    secret_page::switched(&store, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true);
    drop(store);

    let expected = format!(
        "Remote report: secret|build-key computer={LAPTOP} holder=agent:build-agent agent_only signer=unknown state=live duration=always expiry=none; removal has started\n\
         Remote report: secret|deploy-key computer={STUDIO} holder=flow:deploy@2/studio-install signer=unknown state=live duration=version methods=GET expiry=none {}\n\
         In remote reports, live means the other computer reported applying the permission.\n\
         This vault cannot confirm whether access still works there, even if the row disappears.\n",
        shown_reference()
    );
    for verb in ["list", "grants"] {
        let out = list_online(&vault, verb, shown_page());
        let (stdout, stderr) = checked_text(&out);
        assert!(out.status.success(), "secret {verb}: {stderr}");
        assert_eq!(stdout, expected, "secret {verb}");
        assert_eq!(terminal_samples()[verb]["stdout"], stdout);
        assert!(stderr.is_empty(), "secret {verb}: {stderr}");
    }
}

#[test]
fn remote_revocation_waiting_date_and_incomplete_warning_are_printed_once() {
    let vault = GrantCliVault::new("pending-shown-reports");
    vault.bootstrap();
    let mut page = shown_page();
    page["result"]["shown_grants"][0]["grant"]["removing_since_ms"] = json!(1_700_000_000_000_i64);
    page["result"]["shown_grants_incomplete"] = json!(true);
    for verb in ["list", "grants"] {
        let out = list_online(&vault, verb, page.clone());
        let (stdout, stderr) = checked_text(&out);
        assert!(out.status.success() && stderr.is_empty(), "{verb}: {out:?}");
        assert_eq!(
            terminal_samples()["waiting_and_incomplete"]["stdout"],
            stdout
        );
    }
    page["result"]
        .as_object_mut()
        .unwrap()
        .remove("shown_grants");
    let out = list_online(&vault, "grants", page);
    let (stdout, stderr) = checked_text(&out);
    assert!(out.status.success() && stderr.is_empty(), "{out:?}");
    assert_eq!(
        stdout,
        "Some revocations may still be waiting for another computer.\n"
    );
}

#[test]
fn remote_reports_distinguish_permissions_for_the_same_holder_and_key() {
    let vault = GrantCliVault::new("shown-same-holder");
    vault.bootstrap();
    let mut page = shown_page();
    let rows = page["result"]["shown_grants"].as_array_mut().unwrap();
    rows[0]["computer"] = json!(STUDIO);
    rows[0]["name"] = json!("deploy-key");
    rows[0]["grant"]["holder"] = rows[1]["grant"]["holder"].clone();
    rows[0]["grant"]["duration"] = json!("version");
    rows[0]["grant"]["methods"] = json!(["POST"]);
    let out = list_online(&vault, "grants", page);
    let (stdout, stderr) = checked_text(&out);
    assert!(out.status.success(), "{stderr}");
    let mut lines = stdout.lines();
    let removing = lines.next().unwrap();
    let live = lines.next().unwrap();
    assert!(removing.contains("methods=POST"));
    assert!(!removing.contains("shown:") && !removing.contains(REMOVING_ID));
    assert!(live.contains("methods=GET") && live.ends_with(&shown_reference()));
    assert_eq!(terminal_samples()["same_key_and_holder"]["stdout"], stdout);
    assert!(!stdout.contains("last_use"));
}

#[test]
fn shown_report_labels_cannot_write_terminal_controls() {
    let vault = GrantCliVault::new("shown-labels-terminal-controls");
    vault.bootstrap();
    let mut page = shown_page();
    let row = &mut page["result"]["shown_grants"][0];
    row["name"] = json!("build\nforged-row");
    row["computer"] = json!(format!("{LAPTOP}\x1b[2J"));
    row["grant"]["holder"]["agent_id"] = json!("build\ragent");
    let out = list_online(&vault, "grants", page);
    let (stdout, stderr) = checked_text(&out);
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains(r"secret|build\nforged-row"), "{stdout}");
    assert!(stdout.contains(r"agent:build\ragent"), "{stdout}");
    assert!(stdout.contains(r"\u{1b}[2J"), "{stdout}");
    assert!(!stdout.contains(['\x1b', '\r']), "{stdout}");
    assert!(
        !stdout.lines().any(|line| line.starts_with("forged-row")),
        "{stdout}"
    );
}

#[test]
fn shown_revoke_sends_the_exact_nested_v2_request_and_reports_the_outcome() {
    let vault = GrantCliVault::new("shown-revoke-replies");
    vault.bootstrap();
    let reference = shown_reference();
    let args = ["secret", "revoke", "--grant-id", &reference];
    let request = json!({
        "op": "admin.secret_revoke_grant", "v": 2,
        "shown": {"grant_id": SHOWN_ID, "computer": STUDIO, "record_digest": SHOWN_DIGEST},
    });
    let samples = terminal_samples();
    let shown = &samples["shown_revoke"];
    assert_eq!(
        shown["args"],
        json!(["ck", "auth", "secret", "revoke", "--grant-id", reference])
    );
    assert_eq!(shown["op_body"], request);
    for (case, reply, code, message) in [
        ("revoked", Some((FrameType::Response, json!({"result": {"outcome": "revoked"}}))), 0,
         "Revocation has started. Access may still work on the other computer.\n"),
        ("not_found", Some((FrameType::Response, json!({"result": {"outcome": "not_found"}}))), 6,
         "Removal did not start: the shown grant was not found or is no longer revocable."),
        ("transient", Some((FrameType::Error, json!({"code": "admin_refused", "message": "callosum_unavailable/transient"}))), 6,
         "Removal did not start: could not check the shown grant (callosum_unavailable/transient)."),
        ("lost", None, 5, "Revocation may have started. Check `ck auth secret grants` before retrying."),
    ] {
        let out = admin_online(&vault, &args, request.clone(), reply);
        let (stdout, stderr) = checked_text(&out);
        assert_eq!(out.status.code(), Some(code), "{stdout}{stderr}");
        if code == 0 {
            assert_eq!(stdout, message);
            assert_eq!(shown[case]["exit"], code);
            assert_eq!(shown[case]["stdout"], stdout);
            assert!(stderr.is_empty(), "{stderr}");
        } else {
            assert!(stdout.is_empty(), "{stdout}");
            assert!(stderr.contains(message), "{stderr}");
            if code == 5 {
                assert!(!stderr.contains("did not start"), "{stderr}");
            } else {
                assert_eq!(shown[case]["exit"], code);
                assert_eq!(shown[case]["message"], message);
            }
        }
    }
}

#[test]
fn malformed_or_offline_shown_revoke_never_uses_the_plain_writer() {
    let vault = GrantCliVault::new("shown-revoke-no-offline");
    vault.bootstrap();
    let fingerprint = STUDIO.strip_prefix("fed-computer:").unwrap();
    for value in [
        "shown:".to_owned(),
        format!("shown:{fingerprint}:{SHOWN_ID}"),
        format!("shown:{fingerprint}:{SHOWN_ID}:{SHOWN_DIGEST}:extra"),
        format!("shown:{STUDIO}:{SHOWN_ID}:{SHOWN_DIGEST}"),
        format!(
            "shown:{}:{SHOWN_ID}:{SHOWN_DIGEST}",
            fingerprint.to_uppercase()
        ),
        format!("shown:{fingerprint}:01HF7YB0000000000000000001:{SHOWN_DIGEST}"),
        format!("shown:{fingerprint}:{}:{SHOWN_DIGEST}", &SHOWN_ID[1..]),
        format!("shown:{fingerprint}:{SHOWN_ID}:{}", &SHOWN_DIGEST[1..]),
        format!("shown:{fingerprint}:{SHOWN_ID}:{SHOWN_DIGEST}\x1b"),
    ] {
        let out = vault.run(&["secret", "revoke", "--grant-id", &value]);
        let (stdout, stderr) = checked_text(&out);
        assert!(!out.status.success(), "{stdout}{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains("Invalid shown grant reference"), "{stderr}");
        assert!(!stderr.contains('\x1b'), "{stderr}");
    }
    let reference = shown_reference();
    let out = vault.run(&["secret", "revoke", "--grant-id", &reference]);
    let (stdout, stderr) = checked_text(&out);
    assert_eq!(out.status.code(), Some(6), "{stdout}{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("A running vault is required for a shown grant. Removal did not start.")
    );
}
