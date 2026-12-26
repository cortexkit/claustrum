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
        sync_local::tests::{count, item_meta},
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
use serde_json::{json, Value};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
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
                reports: None,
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
        .check_secret_this_computer_only_target("sudo", None)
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
