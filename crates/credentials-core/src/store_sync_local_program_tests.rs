//! Sudo passwords on several computers. Two vaults exchange their real lists here, without
//! the hub between them.

use super::{live::WITHOUT_LOCAL_PROGRAMS, *};
use crate::{
    admin_approval::ApprovalGuard,
    agent_secret::{
        deposit_plaintext, AskingScope, LocalUse, SecretError, SecretMaterial, SecretPut,
        SecretSender, SecretUse, UseTarget,
    },
    store::{
        store_agent_secrets::delete_elsewhere::{
            check_pinned_elsewhere_domain, ElsewhereDeleteBinding,
        },
        sync_local::tests::{count, item_meta, item_value},
        taxonomy_tests::rig,
        ReviewedRow,
    },
    sync_seal::LOCAL_PROGRAM_CAPABILITY,
    test_support::TestTempDir,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccc";
const STREAM: &str = "pair";
const NOW: i64 = 1_700_000_000_000;

struct Vault {
    _root: TestTempDir,
    store: EncryptedStore,
    machine: &'static str,
}

impl Vault {
    /// A vault that has started on `machine` and may exchange items.
    fn new(label: &str, machine: &'static str, seed: u8) -> Self {
        let vault = Self::before_the_update(label, machine, seed);
        vault.store.settle_local_programs(Some(machine)).unwrap();
        vault
    }

    /// The same vault, whose program doesn't record the computer of a row yet.
    fn before_the_update(label: &str, machine: &'static str, seed: u8) -> Self {
        let (root, store) = rig(label, seed);
        store.ensure_sync_key().unwrap();
        store
            .set_federation_self_member_audited(
                &format!("fed-computer:{machine}"),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(
                    tx,
                    crate::federation::MEMBER_MAPPING_SETTING,
                    "true",
                )?;
                let token = recovery_id_tx(tx)?.unwrap();
                assert!(end_sync_recovery_tx(tx, &token)?);
                Ok(())
            })
            .unwrap();
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        Self {
            _root: root,
            store,
            machine,
        }
    }

    fn try_put(
        &self,
        name: &str,
        password: &str,
        this_computer_only: bool,
    ) -> Result<Value, StoreOpError> {
        let material =
            SecretMaterial::LocalProgram(crate::secret::Secret::new(password.to_owned()));
        self.store.secret_put_approved(
            &SecretPut {
                port: None,
                name: name.into(),
                kind: "local_program".into(),
                host: None,
                path_prefix: None,
                location: None,
                origin: None,
                rules: None,
                origins: None,
                program: Some("sudo".into()),
                r#use: Some("sudo_password".into()),
                targets: Some(json!([{"user":"root"}])),
                material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
            },
            "fixture",
            ApprovalGuard::EXEMPT,
            this_computer_only,
        )
    }

    fn put(&self, name: &str, password: &str) {
        self.try_put(name, password, false).unwrap();
    }

    fn put_api_key(&self, name: &str) {
        let material =
            SecretMaterial::ApiKey(crate::secret::Secret::new(b"fixture-service-key".to_vec()));
        self.store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: name.into(),
                    kind: "agent_api_key".into(),
                    host: Some("x.test".into()),
                    path_prefix: None,
                    location: Some("authorization_bearer".into()),
                    origin: None,
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
                },
                "fixture",
            )
            .unwrap();
    }

    /// Let the next request for `name` through once, as an answered card does.
    fn allow_once(&self, name: &str) {
        let UseTarget::LocalProgram(local) = sudo(name).target else {
            unreachable!("a sudo request")
        };
        let added = self
            .store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                         scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                         envelope_sha256, asking_member_id, local_use)
                     SELECT 'grant-' || name, name, incarnation, 'reserved:prefrontal-core',
                         'worker', 'W', 'scope', 'once', ?2, ?3, 'hash', '', ?4
                     FROM agent_secrets WHERE name = ?1",
                    rusqlite::params![name, NOW + 60_000, NOW, local.members().to_string()],
                )
            })
            .unwrap();
        assert_eq!(added, 1);
    }

    /// `Ok(None)` when the vault asks the person first.
    fn ask(&self, name: &str) -> Result<Option<String>, SecretError> {
        match self.store.secret_use(&sudo(name), || NOW) {
            Ok(outcome) => Ok(outcome.reply["value"].as_str().map(str::to_owned)),
            Err(refusal) => Err(refusal.error),
        }
    }

    fn list(&self) -> Value {
        self.store.secret_desktop_list(|| NOW).unwrap()
    }

    fn own(&self) -> Vec<Value> {
        self.list()["secrets"].as_array().unwrap().clone()
    }

    /// The copies of other computers as `(computer, name)`.
    fn elsewhere(&self) -> Vec<(String, String)> {
        let list = self.list();
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        list.get("programs_elsewhere")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|entry| {
                let secrets = entry["secrets"].as_array().unwrap();
                secrets
                    .iter()
                    .map(|secret| (text(&entry["computer"]), text(&secret["name"])))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn copy(&self) -> Value {
        self.list()["programs_elsewhere"][0]["secrets"][0].clone()
    }

    fn copy_items(&self) -> Vec<SyncResolveCandidate> {
        self.copy()["sync"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| SyncResolveCandidate {
                item_id: item["item_id"].as_str().unwrap().into(),
                version: item["version"].as_u64().unwrap(),
            })
            .collect()
    }

    fn meets(&self, peer: &Self, capabilities: &[&str]) {
        let public = peer.store.ensure_sync_key().unwrap();
        let target = SyncWriteTarget {
            fingerprint: peer.machine,
            stream_key: STREAM,
            box_id: peer.machine,
            key: &public,
        };
        self.store
            .record_verified_sync_target(&target, None, || true)
            .unwrap();
        let capabilities = capabilities.iter().map(|name| (*name).to_owned()).collect();
        self.store
            .record_sync_peer_features(
                vec![(peer.machine.into(), STREAM.into(), capabilities)],
                || true,
            )
            .unwrap();
    }

    /// Send this vault's list to `peer`. Returns the names in it, or `None` if it has
    /// nothing new for that vault.
    fn send(&self, peer: &Self) -> Option<Vec<String>> {
        let public = peer.store.ensure_sync_key().unwrap();
        let own_key = self.store.ensure_sync_key().unwrap().key_id();
        let target = SyncWriteTarget {
            fingerprint: peer.machine,
            stream_key: STREAM,
            box_id: peer.machine,
            key: &public,
        };
        let write = self
            .store
            .prepare_sync_write(&target, self.machine, &own_key, true, false)
            .unwrap()?;
        let _held = self
            .store
            .reserve_sync_write(&target, self.machine, &write)
            .unwrap()
            .unwrap();
        self.store
            .record_sync_delivery(&target, self.machine, &write)
            .unwrap();
        peer.receive(
            self.machine,
            write.generation().get() as u64,
            write.plaintext(),
        );
        let list: Value = serde_json::from_slice(write.plaintext()).unwrap();
        let mut names: Vec<_> = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["name"]["id"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        Some(names)
    }

    fn receive(&self, writer: &str, generation: u64, plaintext: &[u8]) {
        let outcome = self
            .store
            .apply_current_sync_list(
                &SyncReadContext {
                    fingerprint: writer,
                    stream_key: STREAM,
                    writer_box: writer,
                    own_box: self.machine,
                    generation,
                },
                plaintext,
                || true,
            )
            .unwrap();
        assert_eq!(outcome, Some(SyncApplyOutcome::Applied));
    }
}

fn sudo(name: &str) -> SecretUse {
    SecretUse {
        name: name.into(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: "reserved:prefrontal-core".into(),
            kind: "worker".into(),
            scope_ref: "W".into(),
            epoch: 7,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some("agent-A".into()),
        target: UseTarget::LocalProgram(
            LocalUse::from_value(&json!({"program":"sudo","use":"sudo_password",
                "target":{"user":"root"},"command":"apt upgrade","workdir":"/home/u",
                "purpose":"update","expects":"password prompt","undoable":"no"}))
            .unwrap(),
        ),
    }
}

fn computer(machine: &str) -> String {
    format!("fed-computer:{machine}")
}

fn pair(label: &str) -> (Vault, Vault) {
    let a = Vault::new(&format!("{label}-a"), A, 41);
    let b = Vault::new(&format!("{label}-b"), B, 42);
    a.meets(&b, &[LOCAL_PROGRAM_CAPABILITY]);
    b.meets(&a, &[LOCAL_PROGRAM_CAPABILITY]);
    (a, b)
}

#[test]
fn each_computer_keeps_its_own_password_of_the_same_name() {
    let (a, b) = pair("same-name");
    a.put("sudo", "password of a");
    b.put("sudo", "password of b");
    assert_eq!(a.send(&b).unwrap(), [format!("sudo@{A}")]);
    assert_eq!(b.send(&a).unwrap(), [format!("sudo@{B}")]);
    for (vault, other, password) in [(&a, B, "password of a"), (&b, A, "password of b")] {
        let own = vault.own();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0]["sync"]["items"].as_array().unwrap().len(), 1);
        assert!(own[0].get("sync_conflict").is_none());
        assert_eq!(vault.elsewhere(), [(computer(other), "sudo".to_owned())]);
        let copy = vault.copy();
        assert!(copy.get("sync_conflict").is_none());
        assert_eq!(copy["kind"], "local_program");
        assert_eq!(copy["program"], "sudo");
        assert_eq!(copy["targets"], json!([{"user":"root"}]));
        assert!(!vault.list().to_string().contains("password of"));
        vault.allow_once("sudo");
        assert_eq!(vault.ask("sudo").unwrap().as_deref(), Some(password));
        assert!(vault.store.active_sync_conditions().unwrap().is_empty());
    }
}

/// A password works on one computer, but its copies are synced. The delete statement
/// names the local password's versions, not the owner or a namesake on another computer.
#[test]
fn a_synced_program_password_delete_names_only_the_local_versions() {
    let (a, b) = pair("prepare-delete");
    a.put("sudo", "password of a");
    b.put("sudo", "password of b");
    a.send(&b).unwrap();
    b.send(&a).unwrap();
    for vault in [&a, &b] {
        let list = vault.list();
        let own = &list["secrets"][0];
        let items = own["sync"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        let local = &items[0];
        assert_eq!(local["owner"], vault.machine);
        assert_ne!(
            local["item_id"],
            vault.copy()["sync"]["items"][0]["item_id"]
        );
        let request = vault
            .store
            .secret_desktop_delete_request("sudo", || NOW)
            .unwrap();
        let bytes = URL_SAFE_NO_PAD
            .decode(request["statement_b64url"].as_str().unwrap())
            .unwrap();
        let statement: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(statement["v"], "ck-secret-delete-statement/v2");
        assert_eq!(statement["all_computers"], true);
        assert_eq!(
            statement["items"],
            json!([{"item_id":local["item_id"], "version":local["version"]}])
        );
    }
}

/// Released apps draw a card for every computer in `other_computers`, so a password without a
/// permission must not put one there.
#[test]
fn a_password_without_a_permission_adds_nothing_to_other_computers() {
    let (a, b) = pair("no-card");
    a.put("sudo", "password of a");
    a.send(&b).unwrap();
    let before = b.list();
    b.store
        .fenced_write(|tx| tx.execute("UPDATE secret_permission_state SET mode = 'fleet'", []))
        .unwrap();
    let after = b.list();
    assert_eq!(after["mode"], "fleet");
    for list in [&before, &after] {
        assert!(list.get("other_computers").is_none(), "{list}");
        let elsewhere = &list["programs_elsewhere"];
        assert_eq!(elsewhere.as_array().unwrap().len(), 1, "{list}");
        assert_eq!(elsewhere[0]["computer"], computer(A));
        let entry = elsewhere[0]["secrets"][0].as_object().unwrap();
        let mut members: Vec<_> = entry.keys().map(String::as_str).collect();
        members.sort_unstable();
        assert_eq!(
            members,
            ["kind", "name", "program", "sync", "targets", "use"]
        );
    }
    assert_eq!(before["programs_elsewhere"], after["programs_elsewhere"]);

    // The device picker names the computer by its current pairing, not the machine id
    // stored with the password. A new pairing doesn't change the items under review.
    let fingerprint = "0102030405060708090a0b0c0d0e0f10";
    let paired = [(A.to_owned(), fingerprint.to_owned())].into();
    let named = b
        .store
        .secret_desktop_list_with(
            crate::store::FleetPageInputs {
                machine: Some(B),
                paired: Some(&paired),
                ..Default::default()
            },
            || NOW,
        )
        .unwrap();
    let mut expected = after;
    expected["programs_elsewhere"][0]["computer"] = json!(computer(fingerprint));
    assert_eq!(named, expected);
}

/// The samples that the apps read. They are made by the vault, never by hand.
#[test]
fn the_recorded_lists_with_another_computers_password_are_current() {
    /// Replace what a fresh vault draws at random or takes from its clock.
    fn settle(value: &mut Value) {
        match value {
            Value::Array(items) => items.iter_mut().for_each(settle),
            Value::Object(fields) => {
                for (key, field) in fields {
                    match key.as_str() {
                        "item_id" => *field = json!("<item_id>"),
                        "incarnation" => *field = json!("<incarnation>"),
                        "created_at_ms" => *field = json!(NOW),
                        _ => settle(field),
                    }
                }
            }
            _ => {}
        }
    }
    let (a, b) = pair("samples");
    a.put("sudo", "password of a");
    b.put("sudo", "password of b");
    a.send(&b).unwrap();
    let mut forwarded = b.list();
    b.store
        .fenced_write(|tx| tx.execute("UPDATE secret_permission_state SET mode = 'fleet'", []))
        .unwrap();
    let mut fleet = b.list();
    assert_eq!(fleet["mode"], "fleet");
    for reply in [&mut forwarded, &mut fleet] {
        crate::test_support::secret_page::project_legacy_secret_list(reply);
    }
    settle(&mut forwarded);
    settle(&mut fleet);
    let samples = json!({"request": {}, "replies": {
        "before_the_switch_to_fleet_permissions": forwarded,
        "fleet_permissions": fleet,
    }});
    let samples = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/secret-list-other-computers-v1/samples.json");
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &samples).unwrap();
    }
    let recorded = std::fs::read_to_string(&path).expect("the recorded secret.list samples");
    assert_eq!(recorded, samples);
}

#[test]
fn another_computers_password_neither_answers_nor_asks() {
    let (a, b) = pair("no-answer");
    a.put("deploy", "password of a");
    a.send(&b).unwrap();
    assert_eq!(b.elsewhere(), [(computer(A), "deploy".to_owned())]);
    for name in ["deploy", &format!("deploy@{A}")] {
        assert_eq!(b.ask(name), Err(SecretError::NotFound));
    }
    assert_eq!(count(&b.store, "secret_pending_requests"), 0);
    assert_eq!(count(&b.store, "agent_secrets"), 0);
    assert_eq!(
        a.ask("deploy"),
        Ok(None),
        "its own computer asks the person"
    );
}

#[test]
fn a_vault_on_another_computer_answers_with_none_of_its_passwords() {
    let vault = Vault::new("moved", A, 43);
    vault.put("sudo", "synced password of a");
    vault.try_put("kept", "marked password of a", true).unwrap();
    vault.allow_once("sudo");
    vault.allow_once("kept");

    for machine in [Some(B), None] {
        vault.store.settle_local_programs(machine).unwrap();
        for name in ["sudo", "kept"] {
            assert_eq!(vault.ask(name), Err(SecretError::NotFound), "{machine:?}");
        }
        let own = vault.own();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0]["name"], "kept");
        let reason = own[0].get("unusable_reason").and_then(Value::as_str);
        assert_eq!(reason, machine.map(|_| "other_computer"), "{machine:?}");
    }

    // The name is free for the password of the computer that the vault runs on now.
    vault.store.settle_local_programs(Some(B)).unwrap();
    vault.put("sudo", "password of b");
    vault.allow_once("sudo");
    assert_eq!(vault.ask("sudo").unwrap().as_deref(), Some("password of b"));
    assert_eq!(vault.elsewhere(), [(computer(A), "sudo".to_owned())]);
}

/// A list that calls the password another computer's makes the apps advise to delete it, and
/// deleting a synced one deletes it on every computer.
#[test]
fn a_password_isnt_called_another_computers_while_this_one_is_unknown() {
    let vault = Vault::new("unknown", A, 45);
    vault.put("sudo", "synced password of a");
    vault.store.settle_local_programs(None).unwrap();
    assert_eq!(vault.ask("sudo"), Err(SecretError::NotFound));
    let own = vault.own();
    assert_eq!(own[0]["name"], "sudo");
    assert_eq!(own[0]["state"], "active");
    assert_eq!(own[0].get("unusable_reason"), None);
    let path = vault
        .store
        .fenced_write(|tx| Ok(tx.path().unwrap().to_owned()))
        .unwrap();
    let listed = agent_secret_inventory_read_only(path.as_ref(), None)
        .unwrap()
        .unwrap();
    assert_eq!(listed.secrets[0].state, "active");
}

#[test]
fn passwords_work_again_once_their_computer_is_back() {
    let vault = Vault::new("back", A, 44);
    vault.put("sudo", "synced password of a");
    vault.try_put("kept", "marked password of a", true).unwrap();
    vault.allow_once("kept");
    vault.store.settle_local_programs(Some(B)).unwrap();
    vault.store.settle_local_programs(None).unwrap();
    vault.store.settle_local_programs(Some(A)).unwrap();
    assert!(vault.elsewhere().is_empty());
    assert_eq!(
        vault.ask("kept").unwrap().as_deref(),
        Some("marked password of a")
    );
    assert_eq!(
        vault.ask("sudo"),
        Ok(None),
        "a permission must be given again"
    );
    vault.allow_once("sudo");
    assert_eq!(
        vault.ask("sudo").unwrap().as_deref(),
        Some("synced password of a")
    );
}

#[test]
fn a_replaced_vault_gets_the_password_of_its_computer_back() {
    let (a, b) = pair("replaced");
    b.put("sudo", "password of b");
    b.send(&a).unwrap();
    let gone = a
        .store
        .sync_removal_targets()
        .unwrap()
        .into_iter()
        .find(|target| target.fingerprint == B)
        .unwrap();
    assert!(a.store.confirm_sync_removal(A, &gone, || true).unwrap());
    // The computer is gone for good as far as anybody knows, and its password stays listed.
    assert_eq!(a.elsewhere(), [(computer(B), "sudo".to_owned())]);
    assert_eq!(count(&a.store, "agent_secrets"), 0);

    let empty = Vault::new("replaced-empty", B, 45);
    a.meets(&empty, &[LOCAL_PROGRAM_CAPABILITY]);
    a.send(&empty).unwrap();
    assert!(empty.elsewhere().is_empty());
    empty.allow_once("sudo");
    assert_eq!(empty.ask("sudo").unwrap().as_deref(), Some("password of b"));
}

#[test]
fn deleting_another_computers_password_takes_it_from_there_too() {
    let (a, b) = pair("delete");
    a.put("sudo", "password of a");
    b.put("sudo", "password of b");
    a.send(&b).unwrap();
    let items = b.copy_items();
    let delete = |of: &str, items: Option<&[SyncResolveCandidate]>| {
        b.store
            .delete_other_computers_secret("sudo", of, items, "fixture")
    };
    assert!(matches!(
        delete(&computer(B), Some(&items)),
        Err(StoreOpError::NotFound)
    ));
    assert!(matches!(
        delete(&computer(A), None),
        Err(StoreOpError::SyncChangeOutdated)
    ));
    let mut stale = items.clone();
    stale[0].version += 1;
    assert!(matches!(
        delete(&computer(A), Some(&stale)),
        Err(StoreOpError::SyncChangeStale)
    ));
    assert_eq!(b.elsewhere().len(), 1);

    assert_eq!(
        delete(&computer(A), Some(&items)).unwrap()["status"],
        "deleted"
    );
    assert!(b.elsewhere().is_empty());
    assert_eq!(b.own().len(), 1, "this computer's own one stays");
    b.send(&a).unwrap();
    assert!(a.own().is_empty());
    assert_eq!(a.ask("sudo"), Err(SecretError::NotFound));
}

#[test]
fn a_vault_that_does_not_declare_it_never_gets_such_a_password() {
    let (a, b) = pair("declared");
    a.meets(&b, &["secret-rule-port/v1", "sync-item-hold/v1"]);
    a.put("sudo", "password of a");
    a.put_api_key("plain");
    assert_eq!(a.send(&b).unwrap(), ["plain"]);
    assert!(b.elsewhere().is_empty());
    a.meets(&b, &[LOCAL_PROGRAM_CAPABILITY]);
    assert_eq!(a.send(&b).unwrap(), ["plain", &format!("sudo@{A}")]);
    assert_eq!(b.elsewhere(), [(computer(A), "sudo".to_owned())]);
}

/// Someone goes back to an earlier version whose declaration is still on the hub.
#[test]
fn an_older_vault_holds_the_password_back_and_nothing_else() {
    let (a, b) = pair("older");
    b.put_api_key("sudo");
    a.put("sudo", "password of a");
    a.put_api_key("plain");
    WITHOUT_LOCAL_PROGRAMS.set(true);
    a.send(&b).unwrap();
    let names: Vec<_> = b.own().iter().map(|row| row["name"].clone()).collect();
    assert_eq!(
        names,
        ["plain", "sudo"],
        "only the readable one is installed"
    );
    assert!(b.elsewhere().is_empty());
    let held = serde_json::to_value(b.store.sync_feedback_for(A, STREAM).unwrap()).unwrap();
    assert_eq!(held["held"].as_array().unwrap().len(), 2);
    assert_eq!(held["deleted"], json!([]));
    // Its own secret of the plain name can still be changed.
    b.store
        .secret_operator_delete_audited("sudo", "fixture")
        .unwrap();
    b.send(&a).unwrap();
    assert_eq!(
        a.own().len(),
        2,
        "nothing was deleted on the other computer"
    );

    WITHOUT_LOCAL_PROGRAMS.set(false);
    b.store
        .prepare_sync_publish(&[(A, STREAM, A)], |_, _, _| true, || true)
        .unwrap();
    assert_eq!(b.elsewhere(), [(computer(A), "sudo".to_owned())]);
}

#[test]
fn a_name_and_a_kind_that_do_not_fit_make_no_secret() {
    let vault = Vault::new("misfit", B, 46);
    let password = SecretMaterial::LocalProgram(crate::secret::Secret::new("pw".into()));
    let key = SecretMaterial::ApiKey(crate::secret::Secret::new(b"fixture-service-key".to_vec()));
    let item = |id: u8, name: &str, local: bool| {
        let (kind, scope, material) = if local {
            (
                "local_program",
                json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
                &password,
            )
        } else {
            (
                "agent_api_key",
                json!({"host":"x.test","path_prefix":"","location":"authorization_bearer"}),
                &key,
            )
        };
        json!({"item_id":format!("{id:032x}"),"owner":A,"name":{"domain":"secret","id":name},
            "version":1,"created_at_ms":10,"value":{"kind":kind,"scope":scope,
                "material":STANDARD.encode(deposit_plaintext(material).expose())}})
    };
    let list = json!({"kind":"list","generation":"1","notes":[],"items":[
            item(1, "bare", true),
            item(2, &format!("key@{A}"), false),
            item(3, &format!("mine@{B}"), false),
            item(4, "short@a", true),
            item(5, &format!("@{A}"), true),
            item(6, "plain", false),
            item(7, &format!("fits@{A}"), true),
        ],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    vault.receive(A, 1, &serde_json::to_vec(&list).unwrap());
    let names: Vec<_> = vault.own().iter().map(|row| row["name"].clone()).collect();
    assert_eq!(names, ["plain"]);
    assert_eq!(vault.elsewhere(), [(computer(A), "fits".to_owned())]);
}

#[test]
fn this_computer_only_is_set_on_the_computer_the_password_belongs_to() {
    let (a, b) = pair("mark");
    a.put("sudo", "password of a");
    a.send(&b).unwrap();
    let refusal = b
        .store
        .check_secret_this_computer_only_target("sudo", None, true)
        .unwrap_err();
    assert_eq!(
        refusal.wire_code(),
        Some("this_computer_only_not_applicable")
    );
    assert!(refusal.to_string().contains(&computer(A)), "{refusal}");

    let mark = |new: bool| {
        let items = a.store.sync_items_for("secret", "sudo").unwrap();
        a.store
            .set_secret_this_computer_only_approved(
                "sudo",
                ReviewedRow::default(),
                new,
                items.as_deref().filter(|_| new),
                "fixture",
                ApprovalGuard::EXEMPT,
            )
            .unwrap();
    };
    mark(true);
    assert!(a.send(&b).unwrap().is_empty());
    assert!(b.elsewhere().is_empty());
    assert_eq!(a.own()[0]["this_computer_only"], true);
    a.allow_once("sudo");
    assert_eq!(a.ask("sudo").unwrap().as_deref(), Some("password of a"));

    mark(false);
    a.send(&b).unwrap();
    assert_eq!(b.elsewhere(), [(computer(A), "sudo".to_owned())]);
}

#[test]
fn a_password_from_before_the_update_starts_to_sync_by_itself() {
    let vault = Vault::before_the_update("update", A, 47);
    vault.put("sudo", "password of a");
    assert_eq!(count(&vault.store, "sync_owned_items"), 0);
    let address = format!("sudo@{A}");
    let item = || item_meta(&vault.store, SyncName::Secret(&address));
    vault.store.settle_local_programs(Some(A)).unwrap();
    let first = item();
    assert!(first.is_some());
    let audit = vault.store.audit_tip().unwrap();
    vault.store.settle_local_programs(Some(A)).unwrap();
    assert_eq!(item(), first, "a later start changes nothing");
    assert_eq!(vault.store.audit_tip().unwrap(), audit);
    vault.allow_once("sudo");
    assert_eq!(vault.ask("sudo").unwrap().as_deref(), Some("password of a"));
}

#[test]
fn a_backup_from_before_the_update_keeps_the_computer_it_was_made_on() {
    let vault = Vault::before_the_update("old-backup", A, 48);
    vault.put("sudo", "password of a");
    vault
        .store
        .fenced_write(|tx| tx.execute("UPDATE sync_state SET current_box = ?1", [A]))
        .unwrap();
    vault.store.settle_local_programs(Some(B)).unwrap();
    assert_eq!(vault.ask("sudo"), Err(SecretError::NotFound));
    assert_eq!(vault.elsewhere(), [(computer(A), "sudo".to_owned())]);
}

fn addr(name: &str, machine: &str) -> String {
    format!("{name}@{machine}")
}

fn peer_password_item(
    id_n: u32,
    owner: &str,
    address: &str,
    version: u64,
    password: &str,
) -> Value {
    let material = SecretMaterial::LocalProgram(crate::secret::Secret::new(password.to_owned()));
    json!({
        "item_id": format!("{id_n:032x}"),
        "owner": owner,
        "name": {"domain":"secret","id":address},
        "version": version,
        "created_at_ms": 100 + i64::from(id_n),
        "value": {
            "kind": "local_program",
            "scope": {"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]},
            "material": STANDARD.encode(deposit_plaintext(&material).expose()),
        },
    })
}

fn receive_peer_items(vault: &Vault, writer: &str, generation: u64, items: Vec<Value>) {
    let list = json!({"kind":"list","generation":generation.to_string(),"notes":[],"items":items,
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    vault.receive(writer, generation, &serde_json::to_vec(&list).unwrap());
}

fn listed_entry(vault: &Vault, computer_id: &str, name: &str) -> Option<Value> {
    let list = vault.list();
    list.get("programs_elsewhere")?
        .as_array()?
        .iter()
        .find(|entry| entry["computer"] == computer_id)?
        .get("secrets")?
        .as_array()?
        .iter()
        .find(|secret| secret["name"] == name)
        .cloned()
}

fn candidates_of(entry: &Value) -> Vec<SyncResolveCandidate> {
    let mut items: Vec<_> = entry["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| SyncResolveCandidate {
            item_id: item["item_id"].as_str().unwrap().to_owned(),
            version: item["version"].as_u64().unwrap(),
        })
        .collect();
    items.sort_by(|a, b| a.item_id.cmp(&b.item_id));
    items
}

fn sql_i64(vault: &Vault, sql: &str, params: &[&str]) -> i64 {
    vault
        .store
        .with_raw_conn(|conn| {
            conn.query_row(
                sql,
                rusqlite::params_from_iter(params.iter().copied()),
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn pending_consumed(vault: &Vault, request_id: &str) -> Option<i64> {
    vault
        .store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT consumed FROM secret_pending_requests WHERE request_id=?1",
                [request_id],
                |r| r.get(0),
            )
            .optional()
        })
        .unwrap()
}

fn pending_summary(vault: &Vault) -> Vec<(String, String, String, String, i64, i64)> {
    vault
        .store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT request_id, request_kind, secret_name, incarnation, request_expires_at_ms, consumed \
                 FROM secret_pending_requests ORDER BY request_id",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn secret_delete_audits(vault: &Vault) -> Vec<(Option<String>, Option<String>, String)> {
    vault
        .store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT credential_id, payload_hash, actor FROM audit_log \
                 WHERE op='secret_delete' ORDER BY rowid",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn table_rows(vault: &Vault, table: &str) -> Vec<Vec<rusqlite::types::Value>> {
    vault
        .store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
            let columns = stmt.column_count();
            let rows = stmt
                .query_map([], |row| {
                    (0..columns)
                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

const APPROVER_ACTOR: &str = "approver:device-1";
const ENVELOPE_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_PENDING_ID: &str = "other-elsewhere-request";

struct ElsewhereFixture {
    a: Vault,
    b: Vault,
    address: String,
    binding: ElsewhereDeleteBinding,
    reviewed: Vec<SyncResolveCandidate>,
    peer_notes: Vec<(String, i64, String)>,
    own_healthy_id: String,
    own_damaged_id: String,
    local_item: Option<(String, i64)>,
    local_request_id: String,
    v3_request_id: String,
}

/// Two peer items from different writers at `sudo@A` (one from C, a writer other than
/// the target machine A), a healthy and a damaged owned item of this vault at the same
/// address (backing points at the damaged one), plus this vault's own local `sudo` with
/// a grant and its own pending local delete request. Pending rows also include a second
/// delete request for `sudo@A` and a v3 request for the target.
fn elsewhere_fixture(label: &str) -> ElsewhereFixture {
    let (a, b) = pair(label);
    a.put("sudo", "password of a");
    b.put("sudo", "password of b");
    a.put("deploy", "deploy of a");
    a.send(&b).unwrap();

    let address = addr("sudo", A);
    let c_item = peer_password_item(0x501, C, &address, 4, "writer c value at a");
    receive_peer_items(&b, C, 1, vec![c_item]);

    let value_bytes =
        serde_json::to_vec(&item_value(&a.store, SyncName::Secret(&address))).unwrap();
    let (own_healthy_id, own_damaged_id) = b
        .store
        .fenced_write(|tx| {
            let healthy = insert_owned_item_tx(
                tx,
                &b.store.key,
                SyncName::Secret(&address),
                NOW,
                None,
                &value_bytes,
            )?;
            let damaged = insert_owned_item_tx(
                tx,
                &b.store.key,
                SyncName::Secret(&address),
                NOW + 1,
                None,
                &value_bytes,
            )?;
            tx.execute(
                "UPDATE sync_owned_items SET corrupt=1 WHERE item_id=?1",
                [&damaged],
            )?;
            associate_backing_tx(tx, SyncName::Secret(&address), &damaged)?;
            Ok((healthy, damaged))
        })
        .unwrap();

    let entry = listed_entry(&b, &computer(A), "sudo").expect("sudo@A is listed");
    assert_ne!(entry["sync"]["update_needed"], json!(true));
    let reviewed = candidates_of(&entry);
    assert_eq!(
        reviewed.len(),
        3,
        "readable healthy owned item and two peer items"
    );
    assert!(reviewed.iter().any(|item| item.item_id == own_healthy_id));
    assert!(
        !reviewed.iter().any(|item| item.item_id == own_damaged_id),
        "the damaged item is in Live::unavailable, never in sync.items"
    );

    let mut peer_notes: Vec<(String, i64, String)> = entry["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["item_id"] != own_healthy_id)
        .map(|item| {
            (
                item["item_id"].as_str().unwrap().to_owned(),
                item["version"].as_i64().unwrap(),
                item["owner"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    peer_notes.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(peer_notes.len(), 2);
    assert!(peer_notes.iter().any(|(_, _, owner)| owner == A));
    assert!(peer_notes.iter().any(|(_, _, owner)| owner == C));

    b.allow_once("sudo");
    let local_item = item_meta(&b.store, SyncName::Secret(&addr("sudo", B)));
    assert!(local_item.is_some());
    let local_incarnation: String = b
        .store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT incarnation FROM agent_secrets WHERE name='sudo'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert!(!local_incarnation.contains('@'));

    let local_request = b
        .store
        .secret_desktop_delete_request("sudo", || NOW)
        .unwrap();
    let local_request_id = local_request["request_id"].as_str().unwrap().to_owned();

    let v3_request = b
        .store
        .secret_desktop_delete_elsewhere_request("sudo", &computer(A), &reviewed, None, || NOW + 1)
        .unwrap();
    let v3_request_id = v3_request["request_id"].as_str().unwrap().to_owned();

    b.store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms) \
                 SELECT ?1,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms \
                 FROM secret_pending_requests WHERE request_id=?2",
                rusqlite::params![OTHER_PENDING_ID, v3_request_id],
            )?;
            tx.execute(
                "INSERT INTO secret_approval_replies (envelope_sha256,fingerprint,delete_op,reply,expires_at_ms) \
                 VALUES (?1,'unrelated-route',1,'{\"kept\":\"before\"}',?2)",
                rusqlite::params!["ff".repeat(32), NOW + 100_000],
            )?;
            Ok(())
        })
        .unwrap();

    let binding = ElsewhereDeleteBinding::new("sudo", A).unwrap();
    assert_eq!(binding.address(), address);
    assert_eq!(count(&b.store, "secret_pending_requests"), 3);
    assert!(secret_delete_audits(&b).is_empty());

    ElsewhereFixture {
        a,
        b,
        address,
        binding,
        reviewed,
        peer_notes,
        own_healthy_id,
        own_damaged_id,
        local_item,
        local_request_id,
        v3_request_id,
    }
}

fn assert_local_namesake_untouched(
    f: &ElsewhereFixture,
    grants_before: &[Vec<rusqlite::types::Value>],
    secrets_before: &[Vec<rusqlite::types::Value>],
) {
    assert_eq!(
        table_rows(&f.b, "agent_secrets"),
        secrets_before,
        "no row in agent_secrets is added, changed or removed"
    );
    assert_eq!(
        table_rows(&f.b, "secret_grants"),
        grants_before,
        "the local namesake's grants stay byte-identical"
    );
    assert_eq!(
        item_meta(&f.b.store, SyncName::Secret(&addr("sudo", B))),
        f.local_item,
        "the local namesake's own sync item and backing stay"
    );
    assert_eq!(
        pending_consumed(&f.b, &f.local_request_id),
        Some(0),
        "the local namesake's pending delete request stays pending"
    );
}

#[test]
fn shared_elsewhere_tx_binds_address_audit_and_only_its_request() {
    let f = elsewhere_fixture("shared-approved");
    let grants_before = table_rows(&f.b, "secret_grants");
    assert!(!grants_before.is_empty());
    let secrets_before = table_rows(&f.b, "agent_secrets");
    let replies_before = table_rows(&f.b, "secret_approval_replies");
    let pending_before = pending_summary(&f.b);
    let a_own_before = f.a.own();

    let mut writes = f.b.store.subscribe_writes();
    writes.borrow_and_update();

    // Run inside an outer fenced transaction, as the v3 commit does: domain check and
    // shared helper on the same `tx`, with no nested transaction or top-level call.
    f.b.store
        .fenced_write(|tx| {
            let domain = check_pinned_elsewhere_domain(
                tx,
                &f.b.store.key,
                &f.binding,
                &computer(A),
                &f.reviewed,
            )?;
            assert_eq!(domain, Ok(()));
            f.b.store.delete_elsewhere_address_tx(
                tx,
                &f.binding,
                APPROVER_ACTOR,
                Some((ENVELOPE_HASH, &f.v3_request_id)),
            )
        })
        .unwrap();

    assert!(
        writes.has_changed().unwrap(),
        "commit notifies sync writers"
    );
    writes.borrow_and_update();

    assert!(listed_entry(&f.b, &computer(A), "sudo").is_none());
    assert_eq!(
        f.b.elsewhere(),
        [(computer(A), "deploy".to_owned())],
        "the other elsewhere password on the same machine stays"
    );
    assert_eq!(
        f.a.own(),
        a_own_before,
        "deleting B's copies does not itself touch machine A's store"
    );

    assert_eq!(
        sql_i64(
            &f.b,
            "SELECT COUNT(*) FROM sync_owned_items WHERE domain='secret' AND name=?1",
            &[&f.address],
        ),
        0
    );
    assert_eq!(
        sql_i64(
            &f.b,
            "SELECT COUNT(*) FROM sync_name_backing WHERE domain='secret' AND name=?1",
            &[&f.address],
        ),
        0
    );
    assert_eq!(
        sql_i64(
            &f.b,
            "SELECT COUNT(*) FROM sync_live_peer_refs WHERE domain='secret' AND name=?1",
            &[&f.address],
        ),
        0,
        "rebuilt peer refs are consumed into notes"
    );
    for item_id in [&f.own_healthy_id, &f.own_damaged_id] {
        assert_eq!(
            sql_i64(
                &f.b,
                "SELECT COUNT(*) FROM sync_retired_items WHERE item_id=?1 AND version=1",
                &[item_id.as_str()],
            ),
            1,
            "owned item {item_id} (healthy or damaged) is retired at its version"
        );
        assert_eq!(
            sql_i64(
                &f.b,
                "SELECT COUNT(*) FROM sync_replace_notes WHERE item_id=?1",
                &[item_id.as_str()],
            ),
            0,
            "retired owned items do not write peer replacement notes"
        );
    }

    for (item_id, version, owner) in &f.peer_notes {
        let note =
            f.b.store
                .with_raw_conn(|conn| {
                    conn.query_row(
                        "SELECT item_id, version, owner FROM sync_replace_notes WHERE item_id=?1",
                        [item_id.as_str()],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, String>(2)?,
                            ))
                        },
                    )
                })
                .unwrap();
        assert_eq!(&note, &(item_id.clone(), *version, owner.clone()));
        let version_str = version.to_string();
        assert_eq!(
            sql_i64(
                &f.b,
                "SELECT COUNT(*) FROM sync_deletion_memory WHERE item_id=?1 AND version=?2 AND cause='note'",
                &[item_id.as_str(), version_str.as_str()],
            ),
            1,
            "versioned deletion memory is recorded for peer item {item_id}"
        );
    }

    assert_local_namesake_untouched(&f, &grants_before, &secrets_before);
    assert_eq!(pending_consumed(&f.b, &f.v3_request_id), Some(1));
    assert_eq!(pending_consumed(&f.b, OTHER_PENDING_ID), Some(0));
    assert_eq!(count(&f.b.store, "secret_pending_requests"), 3);
    let mut expected_pending = pending_before;
    for row in &mut expected_pending {
        if row.0 == f.v3_request_id {
            row.5 = 1;
        }
    }
    assert_eq!(
        pending_summary(&f.b),
        expected_pending,
        "only the target request's consumed flag changes"
    );

    assert_eq!(
        secret_delete_audits(&f.b),
        vec![(
            Some(format!("secret|{}", f.address)),
            Some(ENVELOPE_HASH.to_owned()),
            APPROVER_ACTOR.to_owned(),
        )],
        "exactly one SecretDelete audit bound to actor, address and envelope hash"
    );
    assert_eq!(
        table_rows(&f.b, "secret_approval_replies"),
        replies_before,
        "the shared helper never writes or clears kept replies itself"
    );

    // The local namesake's own grant still releases its password.
    assert_eq!(f.b.ask("sudo"), Ok(Some("password of b".to_owned())));
}

#[test]
fn shared_elsewhere_tx_late_audit_failure_rolls_back_and_retry_succeeds() {
    let f = elsewhere_fixture("shared-rollback");
    let tables = [
        "agent_secrets",
        "secret_grants",
        "secret_pending_requests",
        "secret_approval_replies",
        "sync_owned_items",
        "sync_retired_items",
        "sync_replace_notes",
        "sync_deletion_memory",
        "sync_live_peer_refs",
        "sync_name_backing",
        "sync_held_rows",
        "audit_log",
    ];
    let before: Vec<_> = tables.iter().map(|t| table_rows(&f.b, t)).collect();
    let audit_tip = f.b.store.audit_tip().unwrap();

    let mut writes = f.b.store.subscribe_writes();
    writes.borrow_and_update();

    f.b.store
        .fenced_write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER stop_elsewhere_delete_audit BEFORE INSERT ON audit_log \
                 WHEN NEW.op = 'secret_delete' BEGIN \
                 SELECT RAISE(ABORT, 'stop elsewhere delete audit'); END;",
            )?;
            Ok(())
        })
        .unwrap();
    writes.borrow_and_update();

    let failed = f.b.store.fenced_write(|tx| {
        let domain = check_pinned_elsewhere_domain(
            tx,
            &f.b.store.key,
            &f.binding,
            &computer(A),
            &f.reviewed,
        )?;
        assert_eq!(domain, Ok(()));
        f.b.store.delete_elsewhere_address_tx(
            tx,
            &f.binding,
            APPROVER_ACTOR,
            Some((ENVELOPE_HASH, &f.v3_request_id)),
        )
    });
    assert!(
        failed.is_err(),
        "a failing audit write fails the store write"
    );
    assert!(
        !writes.has_changed().unwrap(),
        "a rolled-back transaction sends no sync notification"
    );

    f.b.store
        .fenced_write(|tx| {
            tx.execute_batch("DROP TRIGGER stop_elsewhere_delete_audit")?;
            Ok(())
        })
        .unwrap();

    for (table, snapshot) in tables.iter().zip(&before) {
        assert_eq!(
            &table_rows(&f.b, table),
            snapshot,
            "table {table} is unchanged after late audit failure"
        );
    }
    assert_eq!(f.b.store.audit_tip().unwrap(), audit_tip);

    // Retry with the same request, reviewed set, actor and envelope succeeds and also
    // records the caller's kept reply in the same transaction.
    let kept_reply = json!({"results":[{"request_id":f.v3_request_id,"outcome":"granted"}]});
    f.b.store
        .fenced_write(|tx| {
            let domain = check_pinned_elsewhere_domain(
                tx,
                &f.b.store.key,
                &f.binding,
                &computer(A),
                &f.reviewed,
            )?;
            assert_eq!(domain, Ok(()));
            f.b.store.delete_elsewhere_address_tx(
                tx,
                &f.binding,
                APPROVER_ACTOR,
                Some((ENVELOPE_HASH, &f.v3_request_id)),
            )?;
            tx.execute(
                "INSERT INTO secret_approval_replies (envelope_sha256,fingerprint,delete_op,reply,expires_at_ms) \
                 VALUES (?1,'approver-route',1,?2,?3)",
                rusqlite::params![ENVELOPE_HASH, kept_reply.to_string(), NOW + 60_000],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(writes.has_changed().unwrap());
    assert_eq!(pending_consumed(&f.b, &f.v3_request_id), Some(1));
    assert_eq!(pending_consumed(&f.b, OTHER_PENDING_ID), Some(0));
    assert_eq!(pending_consumed(&f.b, &f.local_request_id), Some(0));
    assert_eq!(
        secret_delete_audits(&f.b),
        vec![(
            Some(format!("secret|{}", f.address)),
            Some(ENVELOPE_HASH.to_owned()),
            APPROVER_ACTOR.to_owned(),
        )]
    );
    assert_eq!(
        table_rows(&f.b, "sync_replace_notes").len(),
        f.peer_notes.len(),
        "notes are written once despite the rolled-back first attempt"
    );

    // Running the mutation again for the now-consumed request fails and leaves sync,
    // request, reply and audit state unchanged.
    let after_success = [
        "secret_pending_requests",
        "secret_approval_replies",
        "sync_retired_items",
        "sync_replace_notes",
        "audit_log",
    ]
    .map(|t| table_rows(&f.b, t));
    let again = f.b.store.fenced_write(|tx| {
        f.b.store.delete_elsewhere_address_tx(
            tx,
            &f.binding,
            APPROVER_ACTOR,
            Some((ENVELOPE_HASH, &f.v3_request_id)),
        )
    });
    assert!(
        again.is_err(),
        "an already-consumed request cannot delete again"
    );
    for (table, snapshot) in [
        "secret_pending_requests",
        "secret_approval_replies",
        "sync_retired_items",
        "sync_replace_notes",
        "audit_log",
    ]
    .iter()
    .zip(&after_success)
    {
        assert_eq!(&table_rows(&f.b, table), snapshot, "{table} unchanged");
    }
    assert_eq!(secret_delete_audits(&f.b).len(), 1);
}

#[test]
fn shared_elsewhere_tx_guards_local_addresses_and_non_delete_requests() {
    let f = elsewhere_fixture("shared-guards");
    assert!(ElsewhereDeleteBinding::from_address("sudo").is_none());
    assert!(ElsewhereDeleteBinding::new("sudo", "short").is_none());

    let secrets_before = table_rows(&f.b, "agent_secrets");
    let grants_before = table_rows(&f.b, "secret_grants");
    let audit_before = secret_delete_audits(&f.b);

    // A binding for this computer's own address (which has a local row here) is
    // refused before any write under either audit mode.
    let own_binding = ElsewhereDeleteBinding::new("sudo", B).unwrap();
    for envelope in [None, Some((ENVELOPE_HASH, f.local_request_id.as_str()))] {
        let actor = if envelope.is_some() {
            APPROVER_ACTOR
        } else {
            "offline-cli"
        };
        let result = f.b.store.fenced_write(|tx| {
            f.b.store
                .delete_elsewhere_address_tx(tx, &own_binding, actor, envelope)
        });
        assert!(result.is_err(), "an address with a local row is refused");
    }
    assert_eq!(table_rows(&f.b, "agent_secrets"), secrets_before);
    assert_eq!(table_rows(&f.b, "secret_grants"), grants_before);
    assert_eq!(pending_consumed(&f.b, &f.local_request_id), Some(0));
    assert!(listed_entry(&f.b, &computer(B), "sudo").is_none());
    assert_eq!(
        item_meta(&f.b.store, SyncName::Secret(&addr("sudo", B))),
        f.local_item
    );

    // An unknown request id or a non-delete pending request cannot authorize the
    // shared approved mutation, and failure rolls back all sync changes.
    f.b.store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms) \
                 VALUES ('approve-kind-row','approve','sudo',?1,?2,X'03',?3,?4)",
                rusqlite::params![f.address, computer(B), "ab".repeat(32), NOW + 60_000],
            )?;
            Ok(())
        })
        .unwrap();
    // The local password has the same name and a valid open delete request,
    // but that request cannot authorize a deletion on another computer.
    for bad_request in [
        "missing-request-row",
        "approve-kind-row",
        &f.local_request_id,
    ] {
        let retired_before = table_rows(&f.b, "sync_retired_items");
        let notes_before = table_rows(&f.b, "sync_replace_notes");
        let result = f.b.store.fenced_write(|tx| {
            f.b.store.delete_elsewhere_address_tx(
                tx,
                &f.binding,
                APPROVER_ACTOR,
                Some((ENVELOPE_HASH, bad_request)),
            )
        });
        assert!(result.is_err(), "{bad_request} must be refused");
        assert_eq!(table_rows(&f.b, "sync_retired_items"), retired_before);
        assert_eq!(table_rows(&f.b, "sync_replace_notes"), notes_before);
        assert_eq!(table_rows(&f.b, "agent_secrets"), secrets_before);
        assert_eq!(secret_delete_audits(&f.b), audit_before);
        assert!(listed_entry(&f.b, &computer(A), "sudo").is_some());
    }
    assert_eq!(pending_consumed(&f.b, "approve-kind-row"), Some(0));
}

#[test]
fn shared_elsewhere_tx_notifies_the_owner_of_a_peer_only_password() {
    let (a, b) = pair("peer-only");
    a.put("sudo", "password of a");
    a.send(&b).unwrap();
    let items = b.copy_items();
    assert_eq!(items.len(), 1);
    let address = addr("sudo", A);
    assert_eq!(
        sql_i64(
            &b,
            "SELECT COUNT(*) FROM sync_name_backing WHERE domain='secret' AND name=?1",
            &[&address],
        ),
        1
    );
    b.store
        .delete_other_computers_secret("sudo", &computer(A), Some(&items), "cli-actor")
        .unwrap();
    assert!(b.elsewhere().is_empty());
    assert_eq!(a.own().len(), 1);
    b.send(&a).unwrap();
    assert!(a.own().is_empty());
}

#[test]
fn a_delayed_delete_spares_a_newer_version_even_under_the_same_item_id() {
    let (a, b) = pair("delayed-delete");
    a.put("sudo", "password of a");
    a.send(&b).unwrap();
    let reviewed = b.copy_items();
    assert_eq!(reviewed.len(), 1);
    let first = &reviewed[0];
    b.store
        .delete_other_computers_secret("sudo", &computer(A), Some(&reviewed), "fixture")
        .unwrap();
    assert!(b.elsewhere().is_empty());

    // Model an offline save under the original id, not a deletion followed by a new id.
    // Even identical bytes belong to a version the person has not reviewed.
    let address = addr("sudo", A);
    let name = SyncName::Secret(&address);
    let value = serde_json::to_vec(&item_value(&a.store, name)).unwrap();
    a.store
        .fenced_write(|tx| {
            crate::store::sync_local::raise_owned_item_tx(
                tx,
                &a.store.key,
                name,
                &first.item_id,
                first.version,
                &value,
            )
        })
        .unwrap();
    a.allow_once("sudo");
    b.send(&a).unwrap();
    assert_eq!(a.ask("sudo").unwrap().as_deref(), Some("password of a"));
    a.send(&b).unwrap();
    let current = b.copy_items();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].item_id, first.item_id);
    assert_eq!(current[0].version, first.version + 1);
}

#[test]
fn cli_other_computers_delete_contract_and_check_order_are_unchanged() {
    let (a, b) = pair("cli-contract");
    a.put("sudo", "password of a");
    b.put("sudo", "password of b");
    a.send(&b).unwrap();
    b.allow_once("sudo");
    let local_incarnation: String = b
        .store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT incarnation FROM agent_secrets WHERE name='sudo'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    let local_request = b
        .store
        .secret_desktop_delete_request("sudo", || NOW)
        .unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let local_item = item_meta(&b.store, SyncName::Secret(&addr("sudo", B)));
    let items = b.copy_items();

    let mut writes = b.store.subscribe_writes();
    writes.borrow_and_update();

    // Refusal order: target selection before missing reviewed set, then missing set
    // before stale set. Refusals change nothing and notify nobody.
    let wrong_target_none =
        b.store
            .delete_other_computers_secret("sudo", &computer(B), None, "cli-actor");
    assert!(matches!(wrong_target_none, Err(StoreOpError::NotFound)));

    let right_target_none =
        b.store
            .delete_other_computers_secret("sudo", &computer(A), None, "cli-actor");
    assert!(matches!(
        right_target_none,
        Err(StoreOpError::SyncChangeOutdated)
    ));
    assert_eq!(
        right_target_none.unwrap_err().wire_code(),
        Some("statement_outdated")
    );

    let mut stale = items.clone();
    stale[0].version += 1;
    assert!(matches!(
        b.store
            .delete_other_computers_secret("sudo", &computer(B), Some(&stale), "cli-actor"),
        Err(StoreOpError::NotFound)
    ));
    let stale_refusal =
        b.store
            .delete_other_computers_secret("sudo", &computer(A), Some(&stale), "cli-actor");
    assert!(matches!(stale_refusal, Err(StoreOpError::SyncChangeStale)));
    assert_eq!(stale_refusal.unwrap_err().wire_code(), Some("not_found"));

    assert!(
        !writes.has_changed().unwrap(),
        "refusals do not notify sync"
    );
    assert_eq!(b.elsewhere(), [(computer(A), "sudo".to_owned())]);
    assert_eq!(b.copy_items(), items);
    assert!(secret_delete_audits(&b).is_empty());
    assert_eq!(pending_consumed(&b, &local_request), Some(0));

    let result = b
        .store
        .delete_other_computers_secret("sudo", &computer(A), Some(&items), "cli-actor")
        .unwrap();
    assert_eq!(result, json!({"status":"deleted"}));
    assert!(
        writes.has_changed().unwrap(),
        "committed delete notifies sync"
    );
    assert!(b.elsewhere().is_empty());
    assert_eq!(b.own().len(), 1);
    assert_eq!(
        item_meta(&b.store, SyncName::Secret(&addr("sudo", B))),
        local_item
    );
    assert_eq!(pending_consumed(&b, &local_request), Some(0));
    assert_eq!(
        sql_i64(
            &b,
            "SELECT COUNT(*) FROM secret_grants WHERE incarnation=?1",
            &[local_incarnation.as_str()],
        ),
        1,
        "the local namesake's grant row remains"
    );

    let audits = secret_delete_audits(&b);
    assert_eq!(audits.len(), 1);
    let expected_target = format!("secret|sudo@{A}");
    assert_eq!(audits[0].0.as_deref(), Some(expected_target.as_str()));
    assert_eq!(audits[0].2, "cli-actor");
    let hash = audits[0].1.as_deref().unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash
        .bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    assert_eq!(b.ask("sudo"), Ok(Some("password of b".to_owned())));
    b.send(&a).unwrap();
    assert!(
        a.own().is_empty(),
        "the reviewed note removes A's own password"
    );
    assert_eq!(a.ask("sudo"), Err(SecretError::NotFound));
}

#[test]
fn cli_other_computers_delete_checks_stale_set_before_update_needed() {
    let (a, b) = pair("cli-update-order");
    a.put("sudo", "password of a");
    a.send(&b).unwrap();
    let items = b.copy_items();
    assert_eq!(items.len(), 1);

    // A newer member from writer C at address `sudo@A` beside A's readable version
    // makes `sync.update_needed` true while `sync.items` still holds only the readable
    // version. `Live::needs_update` keys on the address, not the writer.
    let mut waiting = peer_password_item(0x601, C, &addr("sudo", A), 1, "unread newer value");
    waiting["value"]["newer_member"] = json!(true);
    receive_peer_items(&b, C, 1, vec![waiting]);

    assert_eq!(b.copy_items(), items);
    assert_eq!(b.copy()["sync"]["update_needed"], json!(true));

    let mut writes = b.store.subscribe_writes();
    writes.borrow_and_update();

    let mut stale = items.clone();
    stale[0].version += 1;
    let stale_refusal =
        b.store
            .delete_other_computers_secret("sudo", &computer(A), Some(&stale), "cli-actor");
    assert!(
        matches!(stale_refusal, Err(StoreOpError::SyncChangeStale)),
        "a mismatched set is stale before the update-needed check"
    );
    assert_eq!(stale_refusal.unwrap_err().wire_code(), Some("not_found"));

    let update_refusal =
        b.store
            .delete_other_computers_secret("sudo", &computer(A), Some(&items), "cli-actor");
    assert!(matches!(
        update_refusal,
        Err(StoreOpError::SyncUpdateNeeded)
    ));
    assert_eq!(
        update_refusal.unwrap_err().wire_code(),
        Some(crate::store::SYNC_UPDATE_NEEDED)
    );

    assert!(
        !writes.has_changed().unwrap(),
        "refusals do not notify sync"
    );
    assert_eq!(b.copy_items(), items);
    assert!(secret_delete_audits(&b).is_empty());
}
