//! The switch window between a secrets home and a computer that forwards to it, with the
//! real handlers on both sides. In this rig A is the home and B forwards to it. Each vault
//! switches to fleet permissions on its own, so for a while one has switched and the other
//! has not.
//!
//! - A switched home refuses every forwarded secret call `mode_changed` before it reads
//!   anything, and B's caller gets today's transient `home_unavailable` body. Nothing is
//!   filed or granted on either vault, and B's entry calls stay on B with today's replies.
//! - A `secret.revoke_flow_grants` on B that covers both B's entry grants and the home's
//!   grants commits B's entry removal first, still answers `home_unavailable`, and a retry
//!   changes nothing more.
//! - After B's own switch it serves every secret call itself, `secret.ssh_sign` included.
//! - `secret.home` keeps today's reply on each vault until that vault switches. The
//!   recorded samples show both sides through the window, in both switch orders and with
//!   one side not answering. Set `CK_EMIT_SECRET_VECTORS=1` to rewrite them.

use super::*;
use claustrum_daemon::test_access::federation::ingress::OP_SECRET_SSH_SIGN;
use claustrum_daemon::test_access::secret_use::{sender_call, serve_flow_approval, UseAnswer};
use credentials_core::store::{DesktopApprovalCheck, DesktopApprovalOp};
use std::path::Path;

/// The recorded `secret.home` samples, relative to the crate root.
const SAMPLES: &str = "tests/fixtures/secret-home-window-v1.json";

/// Every table a filed request, a card or a grant of any kind is written to.
const FILED_OR_GRANTED: [&str; 9] = [
    "secret_pending_requests",
    "secret_grants",
    "secret_flow_grants",
    "flow_entry_requests",
    "flow_entry_grants",
    "secret_filed_requests",
    "secret_prepared_records",
    "secret_agent_cards",
    "fleet_secret_grant_use",
];

/// Switch the vault under `data_dir` to fleet permissions. Only the mode changes; the
/// switch command's retirement of old grants is not what these tests are about.
fn switch_to_fleet(data_dir: &Path) {
    rusqlite::Connection::open(data_dir.join("store.db"))
        .unwrap()
        .execute("UPDATE secret_permission_state SET mode='fleet'", [])
        .unwrap();
}

/// The row count of each [`FILED_OR_GRANTED`] table in the vault under `data_dir`.
fn filed_or_granted(data_dir: &Path) -> Vec<(&'static str, i64)> {
    let db = rusqlite::Connection::open(data_dir.join("store.db")).unwrap();
    FILED_OR_GRANTED
        .iter()
        .map(|table| {
            let count = db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            (*table, count)
        })
        .collect()
}

fn home_unavailable() -> Value {
    json!({"error":{"code":"home_unavailable","class":"transient"}})
}

fn mode_changed() -> Value {
    json!({"error":{"code":"mode_changed","class":"permanent"}})
}

fn principal(sender: &str) -> Principal {
    Principal::Reserved {
        module_id: sender.into(),
    }
}

/// Route B's forwarded `secret.ssh_sign` calls to A too; the parent rig routes only the
/// other secret ops.
fn route_ssh_sign(rig: &Rig) {
    let line = HomeLine {
        home: Arc::downgrade(&rig.home),
        member: rig.requester(),
        script: Arc::default(),
        home_pem: rig.home_pem.clone(),
        asker_public: Vec::new(),
    };
    route_to_home(&rig.vaults.callosum, OP_SECRET_SSH_SIGN, &line);
}

/// The bodies A's handlers sent back to B for `method`, in order.
fn home_replies(rig: &Rig, method: &str) -> Vec<Value> {
    rig.vaults
        .callosum
        .routed_replies()
        .into_iter()
        .filter(|reply| reply.method == method)
        .map(|reply| reply.body)
        .collect()
}

/// A provider-form flow approval for a token key, which is an entry call: it is served on
/// the computer that asks, whatever its secrets home.
fn provider_flow_approval() -> Value {
    let row = credentials_core::catalog::PROVIDER_CATALOG
        .token_key_provider("appstoreconnect")
        .unwrap();
    let mut params = golden("request_flow_approval.request.api_key");
    params["provider"] = json!(row.key);
    params["connect_ref"] = json!("card");
    params["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/"});
    params["methods"] = json!(["GET"]);
    params
}

/// The secret calls a forwarding computer sends to its home today: an agent use, a
/// name-only flow use, a named flow approval and an SSH signature.
fn forwarded_calls() -> [(&'static str, &'static str, Value, &'static str); 4] {
    [
        (
            "aft",
            "secret.use",
            golden("use.request.api_key"),
            OP_SECRET_USE,
        ),
        (
            "basal",
            "secret.use",
            golden("use.request.flow.api_key"),
            OP_SECRET_USE,
        ),
        (
            "basal",
            "secret.request_flow_approval",
            golden("request_flow_approval.request.api_key"),
            OP_SECRET_REQUEST_FLOW_APPROVAL,
        ),
        (
            "aft",
            "secret.ssh_sign",
            golden("ssh_sign.request"),
            OP_SECRET_SSH_SIGN,
        ),
    ]
}

#[tokio::test]
async fn forwarded_calls_to_a_switched_home_answer_home_unavailable_and_file_nothing() {
    let rig = Rig::new("window-forwarded-calls").await;
    route_ssh_sign(&rig);
    // B's own switch for local programs, which it checks before forwarding a signature.
    rig._b
        .store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    // Before A's switch the call is forwarded and A answers it, so the refusals below are
    // the switch's doing and not a broken route.
    let asked = rig.use_on_b("aft", &golden("use.request.api_key")).await;
    assert_eq!(asked["status"], "approval_required", "{asked}");

    switch_to_fleet(&rig.vaults.a.data_dir);
    let home_before = filed_or_granted(&rig.vaults.a.data_dir);
    let forwarding_before = filed_or_granted(&rig.vaults.b.data_dir);
    for (sender, method, params, op) in forwarded_calls() {
        let replies_before = home_replies(&rig, op).len();
        assert_eq!(
            rig.on_b(sender, method, &params).await,
            home_unavailable(),
            "{method} from {sender}"
        );
        // A refused it `mode_changed`, once; B's caller never sees that code.
        assert_eq!(
            home_replies(&rig, op)[replies_before..],
            [mode_changed()],
            "{method} from {sender}"
        );
    }
    assert_eq!(filed_or_granted(&rig.vaults.a.data_dir), home_before);
    assert_eq!(filed_or_granted(&rig.vaults.b.data_dir), forwarding_before);

    // B's entry calls stay on B and keep today's replies: a provider flow approval gets a
    // connect statement issued by B, and a provider use is served on B as well.
    let basal = principal("basal");
    let provider = provider_flow_approval();
    let call = sender_call("secret.request_flow_approval", Some(&basal), &provider).unwrap();
    assert!(matches!(
        rig.reader.route_secret_call(call).await,
        SecretRoute::Local
    ));
    let UseAnswer::Reply(reply) =
        serve_flow_approval(&rig._b.store, Some(&basal), &provider, || {
            rig.vaults.b.clock.wall_ms()
        })
    else {
        panic!("expected a local connect statement");
    };
    assert_eq!(statement(&reply)["member_id"], rig.requester().as_str());
    assert_eq!(
        statement(&reply)["connect"]["provider"],
        provider["provider"]
    );
    let mut provider_use = golden("use.request.flow.api_key");
    provider_use.as_object_mut().unwrap().remove("name");
    provider_use["provider"] = provider["provider"].clone();
    provider_use["target"] = provider["target"].clone();
    let call = sender_call("secret.use", Some(&basal), &provider_use).unwrap();
    assert!(matches!(
        rig.reader.route_secret_call(call).await,
        SecretRoute::Local
    ));
}

#[tokio::test]
async fn a_mixed_flow_revoke_in_the_window_removes_local_entries_first_and_retries_idempotently() {
    let rig = Rig::new("window-mixed-revoke").await;
    let basal = principal("basal");
    let legacy = golden("request_flow_approval.request.api_key");
    // The home holds a flow grant for the install, granted before its switch.
    let asked = rig
        .on_b("basal", "secret.request_flow_approval", &legacy)
        .await;
    rig.grant(&asked, "version");
    // B holds its own entry grant for the same install, approved on B's Desktop.
    let row = credentials_core::catalog::PROVIDER_CATALOG
        .api_key_provider("openai")
        .unwrap();
    let mut selector = legacy.clone();
    selector["provider"] = json!(row.key);
    selector["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/apps"});
    let local = &rig._b.store;
    let now = rig.vaults.b.clock.wall_ms();
    local
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    local
        .create(
            row.default_id,
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "fixture",
                b"local fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    let UseAnswer::Reply(entry) = serve_flow_approval(local, Some(&basal), &selector, || now)
    else {
        panic!("expected a local entry request");
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(entry["statement_b64url"].as_str().unwrap())
        .unwrap();
    let fingerprint = rig.requester();
    let fingerprint = fingerprint.strip_prefix("fed-computer:").unwrap();
    let envelope = json!({"v":"ck-secret-use-envelope/v1",
        "items":[{"request_id":entry["request_id"],"statement_sha256":sha256_hex(&bytes)}],
        "decision":"allow","duration":"version","grant_expires_at_ms":0,
        "device_fingerprint":fingerprint,"issued_at_ms":now});
    let DesktopApprovalCheck::Confirm(plan) = local
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            serde_json::to_vec(&envelope).unwrap(),
            None,
            now,
        )
        .unwrap()
    else {
        panic!("expected a local entry confirmation");
    };
    assert_eq!(
        local.commit_desktop_approval(plan, || now).unwrap()["results"][0]["outcome"],
        "granted"
    );
    let entry_grants = |data_dir: &Path| {
        filed_or_granted(data_dir)
            .into_iter()
            .find(|(table, _)| *table == "flow_entry_grants")
            .unwrap()
            .1
    };
    assert_eq!(entry_grants(&rig.vaults.b.data_dir), 1);

    switch_to_fleet(&rig.vaults.a.data_dir);
    let home_before = filed_or_granted(&rig.vaults.a.data_dir);
    let revoke = json!({"flow_install_id":legacy["flow"]["install_id"],
        "flow_version":legacy["flow"]["version"]});
    assert_eq!(
        rig.on_b("basal", "secret.revoke_flow_grants", &revoke)
            .await,
        home_unavailable()
    );
    // B's entry grant was removed before the forward, even though the home refused.
    assert_eq!(entry_grants(&rig.vaults.b.data_dir), 0);
    let forwarding_after = filed_or_granted(&rig.vaults.b.data_dir);
    assert_eq!(
        rig.on_b("basal", "secret.revoke_flow_grants", &revoke)
            .await,
        home_unavailable()
    );
    assert_eq!(filed_or_granted(&rig.vaults.b.data_dir), forwarding_after);
    // The home answered from no grant of its own and changed nothing.
    assert_eq!(filed_or_granted(&rig.vaults.a.data_dir), home_before);
    assert_eq!(
        home_replies(&rig, OP_SECRET_REVOKE_FLOW_GRANTS),
        [mode_changed(), mode_changed()]
    );
}

#[tokio::test]
async fn after_its_own_switch_a_forwarding_vault_serves_every_secret_call_itself() {
    let rig = Rig::new("window-forwarder-switched").await;
    switch_to_fleet(&rig.vaults.b.data_dir);
    let routed_before = rig.vaults.callosum.routed_replies().len();
    let revoke = golden("request_flow_approval.request.api_key");
    let revoke = json!({"flow_install_id":revoke["flow"]["install_id"]});
    let mut calls: Vec<(&str, &str, Value)> = forwarded_calls()
        .into_iter()
        .map(|(sender, method, params, _)| (sender, method, params))
        .collect();
    calls.push(("basal", "secret.revoke_flow_grants", revoke));
    for (sender, method, params) in calls {
        let call = sender_call(method, Some(&principal(sender)), &params).unwrap();
        assert!(
            matches!(rig.reader.route_secret_call(call).await, SecretRoute::Local),
            "{method} from {sender} was not served on B"
        );
    }
    // Nothing reached the home, not even a lookup.
    assert_eq!(rig.vaults.callosum.routed_replies().len(), routed_before);
}

/// One computer's side of a `secret.home` sample: its member id, its stored mode, the
/// full reply its trusted Desktop route serves, and the computer whose `member_id` a card
/// about this computer's secrets carries.
fn home_side(store: &EncryptedStore, member: &str) -> Value {
    let fleet = store.secret_permissions_fleet().unwrap();
    let reply = store.secret_desktop_home_reply().unwrap();
    // The phone's route serves the same reply without the Desktop's approval hint.
    let now = 1_800_000_000_000;
    let phone = store
        .secret_phone_operation(
            PHONE_FP,
            Some(PHONE_PAIRING),
            now,
            &PhoneOperation::Home,
            || true,
            || now,
        )
        .unwrap();
    let mut without_hint = reply.clone();
    without_hint
        .as_object_mut()
        .unwrap()
        .remove("desktop_approval");
    assert_eq!(phone, without_hint, "{member}");
    let fingerprint = member.strip_prefix("fed-computer:").unwrap();
    assert_eq!(
        reply["desktop_approval"],
        json!({"mode":"confirm","device_fingerprint":fingerprint}),
        "{member}"
    );
    let card_computer = if fleet {
        // A switched computer names no other: it files its own cards.
        assert_eq!(
            without_hint,
            json!({"home":true,"home_member_id":null,"mode":"fleet"})
        );
        json!(member)
    } else {
        // Before its switch a computer answers exactly as before, with no `mode`, and its
        // cards come from the home it names.
        assert!(reply.get("mode").is_none(), "{reply}");
        reply["home_member_id"].clone()
    };
    json!({
        "member_id": member,
        "mode": if fleet { "fleet" } else { "forwarded" },
        "secret_home": reply,
        "card_computer": card_computer,
    })
}

/// What a reader recorded from one computer that did not answer.
fn no_answer(member: &str) -> Value {
    json!({"member_id": member, "secret_home": null})
}

/// Both sides of the rig, the home first.
fn both_sides(rig: &Rig) -> [Value; 2] {
    [
        home_side(&rig.a.store, &rig.home_id()),
        home_side(&rig._b.store, &rig.requester()),
    ]
}

fn step(event: &str, computers: &[Value]) -> Value {
    json!({"event": event, "computers": computers})
}

async fn sample_rig(tag: &str) -> Rig {
    let rig = Rig::new(tag).await;
    for store in [&rig.a.store, &rig._b.store] {
        store
            .set_secret_desktop_confirm_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
    }
    rig
}

#[tokio::test]
async fn secret_home_keeps_todays_reply_on_each_vault_until_its_own_switch() {
    // The home switches first, then the computer that forwards to it.
    let rig = sample_rig("window-home-first").await;
    // Today a card about B's secrets is issued by the home, which B's reply names.
    let issued = statement(&rig.use_on_b("aft", &golden("use.request.api_key")).await);
    let both_forward = both_sides(&rig);
    assert_eq!(both_forward[1]["card_computer"], issued["member_id"]);
    assert_eq!(both_forward[0]["card_computer"], issued["member_id"]);
    switch_to_fleet(&rig.vaults.a.data_dir);
    let home_switched = both_sides(&rig);
    switch_to_fleet(&rig.vaults.b.data_dir);
    let both_switched = both_sides(&rig);

    // The computer that forwards switches first, then the home.
    let other = sample_rig("window-forwarder-first").await;
    let other_both_forward = both_sides(&other);
    assert_eq!(other_both_forward, both_forward);
    switch_to_fleet(&other.vaults.b.data_dir);
    let forwarder_switched = both_sides(&other);
    switch_to_fleet(&other.vaults.a.data_dir);
    assert_eq!(both_sides(&other), both_switched);

    let samples = json!([
        {
            "sample": "forwarded-then-fleet",
            "steps": [
                step("both computers forward to the home", &both_forward),
                step("the home switches first", &home_switched),
                step("the other computer switches", &both_switched),
            ],
        },
        {
            "sample": "fleet-then-forwarded",
            "steps": [
                step("both computers forward to the home", &both_forward),
                step("the other computer switches first", &forwarder_switched),
                step("the home switches", &both_switched),
            ],
        },
        {
            "sample": "dropout-during-the-window",
            "steps": [
                step("the home switches first", &home_switched),
                step(
                    "the other computer stops answering before its switch",
                    &[home_switched[0].clone(), no_answer(&rig.requester())],
                ),
                step("it answers again, still forwarding", &home_switched),
                step("it switches", &both_switched),
            ],
        },
    ]);
    let text = serde_json::to_string_pretty(&samples).unwrap() + "\n";
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(SAMPLES);
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::write(path, text).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), text);
    }
}
