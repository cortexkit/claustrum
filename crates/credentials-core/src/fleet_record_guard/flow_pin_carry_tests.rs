//! What happens to the fleet permissions of automations on a key under Sign-ins & keys when
//! that key is replaced or removed.

use super::flow_binding_tests::{commit_connection, file_connection, trust_local_desktop};
use super::secret_preparation_tests::{saved_key, saved_key_call, signed_preparation};
use super::secret_recovery_tests::recover;
use super::secret_removal_tests::{local_intents, signer_book, INSTALL};
use super::*;
use crate::admin_approval::ApprovalGuard;
use crate::agent_secret::{SecretError, SecretFlowApproval, UseTarget};
use crate::audit::AuditCtx;
use crate::catalog::{ApiKeyProvider, PROVIDER_CATALOG};
use crate::store::fleet_records::secrets::SecretPin;
use crate::store::flow_entries::EntryFlowError;
use crate::store::{
    EntryFlowUse, EntryFlowUseSelector, SyncApplyOutcome, SyncReadContext, TokenKeyWriteMode,
};
use crate::AuditOp;
use base64::engine::general_purpose::STANDARD;

const OLD: &[u8] = b"first-fixture";
const NEXT: &[u8] = b"second-fixture";
const THIRD: &[u8] = b"third-fixture";
const OTHER_INSTALL: &str = "install-two";
/// Later than the real clock, which a replacement and a removal read.
const NOW: i64 = 4_000_000_000_000;
/// The computer whose list brings the keys that a test removes by sync.
const PEER: &str = "dddddddddddddddddddddddddddddddd";

fn provider(key: &str) -> ApiKeyProvider {
    *PROVIDER_CATALOG.api_key_provider(key).unwrap()
}

/// An automation's request to use a key of `provider`.
fn call(provider: &ApiKeyProvider, install: &str, name: &str, version: u64) -> SecretFlowApproval {
    let (mut call, _) = saved_key_call();
    call.name = name.into();
    call.flow.install_id = install.into();
    call.flow.version = version;
    let UseTarget::ApiKey { host, .. } = &mut call.target else {
        unreachable!()
    };
    *host = provider.hosts[0].into();
    call
}

fn openai_call(install: &str) -> SecretFlowApproval {
    call(&provider("openai"), install, "sample", 1)
}

struct Vault {
    dir: TestTempDir,
    descriptor: StorageDescriptor,
    store: EncryptedStore,
    guard: FleetRecordGuard,
    signer: SigningKey,
}

impl Vault {
    fn empty() -> Self {
        let (dir, descriptor, store) = secret_rig();
        Self {
            dir,
            descriptor,
            store,
            guard: FleetRecordGuard::new(MACHINE.into()),
            signer: key(52),
        }
    }

    /// A vault with the OpenAI key `OLD`.
    fn new() -> Self {
        let vault = Self::empty();
        vault
            .store
            .create(provider("openai").default_id, &saved_key(OLD))
            .unwrap();
        vault
    }

    /// Prepare, sign and accept the permission `call` asks for. Returns its key and the
    /// signed container.
    async fn allow(
        &self,
        provider: &ApiKeyProvider,
        call: &SecretFlowApproval,
        now: u64,
    ) -> (RecordKey, Vec<u8>) {
        let built = self.prepare(provider, call, now);
        let (key, bytes) = signed_preparation(&built, &self.signer);
        assert_eq!(self.deliver(&bytes, now).await, applied());
        (key, bytes)
    }

    async fn allow_openai(&self, install: &str, now: u64) -> RecordKey {
        self.allow(&provider("openai"), &openai_call(install), now)
            .await
            .0
    }

    fn prepare(
        &self,
        provider: &ApiKeyProvider,
        call: &SecretFlowApproval,
        now: u64,
    ) -> BuiltSecretPermission {
        self.guard
            .prepare_secret_permission(
                &self.store,
                i64::try_from(now).unwrap(),
                SecretPreparation::FlowCredential {
                    call,
                    credential_id: provider.default_id,
                    provider: provider.key,
                },
            )
            .unwrap()
    }

    async fn deliver(&self, bytes: &[u8], now: u64) -> RecordAnswer {
        let book = signer_book(&self.signer);
        deliver(
            &self.guard,
            &self.store,
            bytes,
            now,
            &book,
            &Reports::default(),
        )
        .await
    }

    fn automation_count(&self, bytes: &[u8]) -> usize {
        self.store
            .count_automations_for_replacement(
                provider("openai").default_id,
                Some(&saved_key(bytes)),
            )
            .unwrap()
    }

    /// Replace the OpenAI key and return what the reply says about automations.
    fn replace(&self, bytes: &[u8]) -> Value {
        let (_, pins) = self
            .store
            .replace_login_key_reviewed(
                provider("openai").default_id,
                &saved_key(bytes),
                "conn-7",
                None,
                &[],
            )
            .unwrap();
        let mut reply = json!({});
        pins.report(&mut reply);
        reply
    }

    /// The key that a run of the automation gets.
    async fn release(&self, call: &SecretFlowApproval) -> Result<Vec<u8>, EntryFlowError> {
        self.release_at(call, NOW).await
    }

    async fn release_at(
        &self,
        call: &SecretFlowApproval,
        now: i64,
    ) -> Result<Vec<u8>, EntryFlowError> {
        let UseTarget::ApiKey { host, path, .. } = &call.target else {
            unreachable!()
        };
        let key = if *host == provider("openai").hosts[0] {
            provider("openai").key
        } else {
            provider("anthropic").key
        };
        let entry = EntryFlowUse {
            selector: EntryFlowUseSelector::Provider(key.into()),
            flow: call.flow.clone(),
            scheme: "https".into(),
            host: host.clone(),
            port: 443,
            path: path.clone(),
            query: None,
            method: "GET".into(),
        };
        let reply = self
            .store
            .use_flow_entry_on_machine(&entry, PROVIDER_CATALOG, Some(MACHINE), || now)
            .await?;
        let released = reply["key_b64url"].as_str().unwrap();
        Ok(URL_SAFE_NO_PAD.decode(released).unwrap())
    }

    /// What `secret.flow_install_status` says about the automation's permission at `now`.
    fn status(&self, call: &SecretFlowApproval, now: i64) -> Value {
        let flow = &call.flow;
        let status = self
            .store
            .flow_install_status(&flow.install_id, flow.version, &flow.code_hash, || now)
            .unwrap();
        let items = status["items"].as_array().unwrap();
        items
            .iter()
            .find(|item| item["kind"] == "grant" && item["name"] == call.name.as_str())
            .unwrap()["state"]
            .clone()
    }

    /// The grant ids that `permissions.list` shows for fleet permissions.
    fn listed(&self) -> Vec<String> {
        let list = self.store.secret_permissions_list(None, NOW).unwrap();
        let rows = list["grants"].as_array().unwrap();
        rows.iter()
            .filter_map(|row| row["fleet"]["grant_id"].as_str().map(str::to_owned))
            .collect()
    }

    /// Whether the accepted permission is marked as one for a replaced key.
    fn marked_replaced(&self, key: &RecordKey) -> bool {
        self.store
            .with_fleet_record_transaction(|tx| {
                tx.test_query(
                    "SELECT entry_replaced FROM fleet_secret_grant_use WHERE grant_id = ?1",
                    [&key.id],
                    |row| row.get(0),
                )
            })
            .unwrap()
    }

    fn sql(&self, sql: &str) {
        self.store
            .with_fleet_record_transaction(|tx| tx.test_execute(sql, []))
            .unwrap();
    }

    fn remove(&self, id: &str) {
        self.store
            .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
}

fn not_found() -> EntryFlowError {
    SecretError::NotFound.into()
}

#[tokio::test]
async fn replacement_moves_every_live_permission_of_both_kinds_to_the_new_key() {
    let vault = Vault::empty();
    let openai = provider("openai");
    trust_local_desktop(&vault.store);
    vault
        .store
        .create_login_key_with_connect_ref(
            PROVIDER_CATALOG,
            openai.default_id,
            &saved_key(OLD),
            "fixture-connection",
            "fixture",
            None,
            ApprovalGuard::EXEMPT,
        )
        .unwrap();
    // One install has a connection from its first version and a signed permission from its
    // second, so it has a row in both kinds of tables and still counts once.
    let connected = openai_call(INSTALL);
    let filed = file_connection(&vault.guard, &vault.store, 2).unwrap();
    let granted = commit_connection(&vault.store, &filed, 3);
    assert_eq!(granted["results"][0]["outcome"], "granted");
    let upgraded = call(&openai, INSTALL, "other", 2);
    vault.allow(&openai, &upgraded, 5).await;
    let second = openai_call(OTHER_INSTALL);
    vault.allow(&openai, &second, 6).await;
    let listed = vault.listed();
    assert_eq!(listed.len(), 2);

    assert_eq!(vault.automation_count(NEXT), 2);
    assert_eq!(vault.replace(NEXT), json!({"automations_kept":2}));

    for call in [&connected, &upgraded, &second] {
        assert_eq!(vault.release(call).await.unwrap(), NEXT);
    }
    for call in [&upgraded, &second] {
        assert_eq!(vault.status(call, NOW), "granted");
    }
    assert_eq!(vault.listed(), listed);

    let fingerprint = |bytes: &[u8]| {
        let print = vault
            .store
            .with_fleet_record_transaction(|tx| Ok(tx.test_fingerprint(bytes)))
            .unwrap();
        print
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let fields = format!("{}\n{}\n2", fingerprint(OLD), fingerprint(NEXT));
    let carried: Vec<_> = vault
        .store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op == "flow_pins_carried")
        .map(|row| row.payload_hash)
        .collect();
    assert_eq!(carried, [Some(fingerprint(fields.as_bytes()))]);
}

#[tokio::test]
async fn replacement_never_revives_a_permission_for_a_previously_replaced_key() {
    let vault = Vault::new();
    let (first, second) = (openai_call(INSTALL), openai_call(OTHER_INSTALL));
    let old = vault.allow_openai(INSTALL, 2).await;
    let other = vault.allow_openai(OTHER_INSTALL, 2).await;
    for grant in [&old, &other] {
        vault.sql(&format!(
            "UPDATE fleet_secret_grant_use SET entry_replaced = 1 WHERE grant_id = '{}'",
            grant.id
        ));
    }
    assert_eq!(vault.replace(NEXT), json!({}));
    for call in [&first, &second] {
        assert_eq!(
            vault.release(call).await,
            Err(EntryFlowError::CredentialReplaced)
        );
        assert_eq!(vault.status(call, NOW), "ended");
    }
    // The person can still see and remove what they signed.
    assert_eq!(vault.listed().len(), 2);
    assert_eq!(vault.automation_count(THIRD), 0);

    // The automation asks again. The new permission takes the place of the old one.
    let built = vault.prepare(&provider("openai"), &first, 10);
    assert_eq!(vault.status(&first, 11), "pending");
    let payload: Value = serde_json::from_slice(&built.payload_bytes).unwrap();
    assert_eq!(payload["replaces"], json!([old.id]));
    let (_, bytes) = signed_preparation(&built, &vault.signer);
    assert_eq!(vault.deliver(&bytes, 12).await, applied());
    assert_eq!(vault.status(&first, NOW), "granted");
    assert_eq!(vault.release(&first).await.unwrap(), NEXT);

    // Going back to the first key doesn't revive the permission that was given for it.
    for bytes in [THIRD, OLD] {
        assert_eq!(vault.automation_count(bytes), 1);
        assert_eq!(vault.replace(bytes), json!({"automations_kept":1}));
        assert_eq!(vault.release(&first).await.unwrap(), bytes);
        assert_eq!(
            vault.release(&second).await,
            Err(EntryFlowError::CredentialReplaced)
        );
        assert_eq!(vault.status(&second, NOW), "ended");
    }
}

#[tokio::test]
async fn a_destination_hold_keeps_its_pin_but_removed_and_expired_permissions_do_not() {
    let vault = Vault::new();
    let live = vault.allow_openai("install-live", 2).await;
    let held = vault.allow_openai("install-held", 2).await;
    let removed = vault.allow_openai("install-removed", 2).await;
    let expired = vault.allow_openai("install-expired", 2).await;
    vault.sql(&format!(
        "UPDATE fleet_secret_grant_use SET destination_changed = 1 WHERE grant_id = '{}'",
        held.id
    ));
    let held_call = openai_call("install-held");
    let held_status = vault.status(&held_call, NOW);
    assert_eq!(vault.release(&held_call).await, Err(not_found()));
    vault.sql(&format!(
        "UPDATE fleet_accepted_grants SET expires_at_ms = 1 WHERE grant_id = '{}'",
        expired.id
    ));
    assert_eq!(
        vault
            .store
            .secret_permissions_revoke(&removed.id, "operator", 3)
            .unwrap(),
        json!({"outcome":"revoked"})
    );

    // A vault from before the switch to fleet permissions never uses these rows.
    vault.sql("UPDATE secret_permission_state SET mode = 'forwarded'");
    assert_eq!(vault.automation_count(NEXT), 0);
    vault.sql("UPDATE secret_permission_state SET mode = 'fleet'");

    assert_eq!(vault.automation_count(NEXT), 1);
    assert_eq!(vault.replace(NEXT), json!({"automations_kept":1}));
    assert!(!vault.marked_replaced(&live));
    assert!(!vault.marked_replaced(&held));
    assert!(vault.marked_replaced(&removed));
    assert!(vault.marked_replaced(&expired));
    vault.store.with_fleet_record_transaction(|tx| {
        let held_on_new_key = tx.test_query(
            "SELECT destination_changed AND entry_fingerprint = ?2 FROM fleet_secret_grant_use WHERE grant_id = ?1",
            rusqlite::params![held.id, tx.test_fingerprint(NEXT).as_slice()],
            |r| r.get::<_, bool>(0),
        )?;
        assert!(held_on_new_key);
        Ok(())
    }).unwrap();
    assert_eq!(
        vault.release(&openai_call("install-live")).await.unwrap(),
        NEXT
    );
    assert_eq!(vault.release(&held_call).await, Err(not_found()));
    assert_eq!(vault.status(&held_call, NOW), held_status);
    for install in ["install-removed", "install-expired"] {
        assert_eq!(
            vault.release(&openai_call(install)).await,
            Err(not_found()),
            "{install}"
        );
        assert_eq!(vault.status(&openai_call(install), NOW), "ended");
    }
}

#[tokio::test]
async fn replacement_carries_a_permission_paused_by_the_clock_without_activating_it() {
    let vault = Vault::new();
    let call = openai_call(INSTALL);
    let paused = vault.allow_openai(INSTALL, 2).await;
    vault.sql(&format!(
        "UPDATE fleet_accepted_grants SET issued_at_ms = {NOW} - 1, expires_at_ms = {NOW} + 1 WHERE grant_id = '{}'",
        paused.id
    ));
    assert_eq!(vault.release_at(&call, 3).await, Err(not_found()));
    vault.replace(NEXT);
    assert_eq!(vault.release_at(&call, 3).await, Err(not_found()));
    assert_eq!(vault.release(&call).await.unwrap(), NEXT);
}

#[tokio::test]
async fn a_carry_that_fails_leaves_the_old_key_and_its_permission() {
    let vault = Vault::new();
    let grant = vault.allow_openai(INSTALL, 2).await;
    // The audit row is written after the pins have moved.
    vault.sql(
        "CREATE TRIGGER reject_carry BEFORE INSERT ON audit_log
         WHEN NEW.op = 'flow_pins_carried'
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    );
    let failed = vault.store.replace_login_key_reviewed(
        provider("openai").default_id,
        &saved_key(NEXT),
        "conn-7",
        None,
        &[],
    );
    assert!(failed.is_err());
    assert!(!vault.marked_replaced(&grant));
    assert_eq!(vault.release(&openai_call(INSTALL)).await.unwrap(), OLD);
}

#[tokio::test]
async fn a_token_key_moves_the_permission_to_its_new_incarnation() {
    let vault = Vault::empty();
    let provider = PROVIDER_CATALOG
        .token_key_provider("appstoreconnect")
        .unwrap();
    let id = provider.default_id;
    let write = |mode| {
        let (incarnation, _, pins) = vault
            .store
            .store_token_key_audited(
                id,
                b"fixture-fields".to_vec(),
                &[],
                &[],
                mode,
                "operator",
                ApprovalGuard::EXEMPT,
            )
            .unwrap();
        let mut reply = json!({});
        pins.report(&mut reply);
        (incarnation, reply)
    };
    let (original, _) = write(TokenKeyWriteMode::Create { media: None });
    let mut call = openai_call(INSTALL);
    let UseTarget::ApiKey { host, .. } = &mut call.target else {
        unreachable!()
    };
    *host = provider.hosts[0].into();
    let built = vault
        .guard
        .prepare_secret_permission(
            &vault.store,
            1,
            SecretPreparation::FlowCredential {
                call: &call,
                credential_id: id,
                provider: provider.key,
            },
        )
        .unwrap();
    let (key, bytes) = signed_preparation(&built, &vault.signer);
    assert_eq!(vault.deliver(&bytes, 2).await, applied());
    // The incarnation that a use would release the key of, or `None` if it is refused.
    let used = || {
        let state = vault
            .store
            .with_fleet_record_transaction(|tx| {
                let row = tx.accepted_grants(FLEET)?[0].rows[0].row_key.clone();
                vault.guard.fleet_secret_use_state(tx, &key, &row, 3)
            })
            .unwrap()?;
        match state.pin {
            SecretPin::Credential(pin) => Some(pin.incarnation),
            SecretPin::Secret(_) => None,
        }
    };
    assert_eq!(used().as_deref(), Some(original.as_str()));

    let (next, reply) = write(TokenKeyWriteMode::Replace);
    assert_ne!(next, original);
    assert_eq!(reply, json!({"automations_kept":1}));
    assert_eq!(used().as_deref(), Some(next.as_str()));
    assert_eq!(vault.status(&call, NOW), "granted");

    let (third, reply) = write(TokenKeyWriteMode::Replace);
    assert_eq!(reply, json!({"automations_kept":1}));
    assert_eq!(used().as_deref(), Some(third.as_str()));
}

/// The signed record doesn't name the material, so everything that reads the record again has
/// to end up at the carried pin.
#[tokio::test]
async fn a_carried_permission_outlives_a_restart_a_recheck_and_a_recovery() {
    let vault = Vault::new();
    let call = openai_call(INSTALL);
    let (_, bytes) = vault.allow(&provider("openai"), &call, 2).await;
    vault.replace(NEXT);

    let Vault {
        dir,
        descriptor,
        store,
        guard,
        signer,
    } = vault;
    let store = restart(store, &descriptor);
    submit_test_book(&store, json!({"fleet_id": FLEET, "membership": "test"}));
    recheck(&guard, &store, 4, vec![public(&signer, None)]).await;
    let vault = Vault {
        dir,
        descriptor,
        store,
        guard,
        signer,
    };
    // Connected Devices may also deliver the same record twice.
    assert_eq!(vault.deliver(&bytes, 5).await, applied());
    assert_eq!(vault.release(&call).await.unwrap(), NEXT);

    let Vault {
        dir,
        descriptor,
        store,
        guard,
        signer,
    } = vault;
    let store = recover(&dir, &descriptor, store);
    let vault = Vault {
        dir,
        descriptor,
        store,
        guard,
        signer,
    };
    let late = u64::try_from(SECRET_GRANT_DELIVER_WINDOW_MS).unwrap() + 1_000;
    assert_eq!(vault.deliver(&bytes, late).await, applied());
    vault.store.fleet_records_caught_up(FLEET, 9).unwrap();
    assert_eq!(vault.release(&call).await.unwrap(), NEXT);
    assert_eq!(vault.status(&call, NOW), "granted");
}

/// Take in the peer's list `generation`, which holds these OpenAI and Anthropic keys.
fn receive(store: &EncryptedStore, generation: u64, keys: &[&str]) {
    let items: Vec<Value> = keys
        .iter()
        .map(|key| {
            let n = if *key == "openai" { 1 } else { 2 };
            json!({"item_id":id(n), "owner":PEER,
                "name":{"domain":"credential", "id":provider(key).default_id},
                "version":1, "created_at_ms":10,
                "value":{"kind":"api_key", "payload":STANDARD.encode(OLD), "provider_ids":[]}})
        })
        .collect();
    let list = json!({"kind":"list", "generation":generation.to_string(), "items":items,
        "notes":[], "for_you":{"floor":"0", "held":[], "deleted":[], "regressed":[],
        "notes_done":[]}});
    let context = SyncReadContext {
        fingerprint: PEER,
        stream_key: "pair",
        writer_box: PEER,
        own_box: MACHINE,
        generation,
    };
    let outcome = store
        .apply_verified_sync_list(&context, &serde_json::to_vec(&list).unwrap())
        .unwrap();
    assert!(outcome == SyncApplyOutcome::Applied);
}

#[tokio::test]
async fn removing_a_key_here_or_by_sync_ends_its_permission_and_queues_one_revoke() {
    for by_sync in [false, true] {
        let vault = Vault::empty();
        let (openai, anthropic) = (provider("openai"), provider("anthropic"));
        if by_sync {
            receive(&vault.store, 1, &["openai", "anthropic"]);
        } else {
            for provider in [&openai, &anthropic] {
                vault
                    .store
                    .create(provider.default_id, &saved_key(OLD))
                    .unwrap();
            }
        }
        let gone = openai_call(INSTALL);
        let stays = call(&anthropic, INSTALL, "other", 1);
        let (removed, _) = vault.allow(&openai, &gone, 2).await;
        let (kept, _) = vault.allow(&anthropic, &stays, 2).await;
        assert_eq!(vault.release(&gone).await.unwrap(), OLD, "{by_sync}");
        assert_eq!(vault.status(&gone, NOW), "granted", "{by_sync}");

        if by_sync {
            receive(&vault.store, 2, &["anthropic"]);
        } else {
            vault.remove(openai.default_id);
        }
        let queued = [(removed.id.clone(), None::<String>, "unbuilt".to_owned())];
        let ended = || {
            assert_eq!(vault.listed(), [kept.id.as_str()], "{by_sync}");
            assert_eq!(vault.status(&gone, NOW), "ended", "{by_sync}");
            assert_eq!(local_intents(&vault.store), queued, "{by_sync}");
        };
        ended();
        assert_eq!(vault.release(&gone).await, Err(not_found()), "{by_sync}");
        assert_eq!(vault.status(&stays, NOW), "granted", "{by_sync}");
        assert_eq!(vault.release(&stays).await.unwrap(), OLD, "{by_sync}");

        // The same key saved again is a new key, and nobody allowed it yet.
        vault
            .store
            .create(openai.default_id, &saved_key(OLD))
            .unwrap();
        ended();
        assert_eq!(vault.release(&gone).await, Err(not_found()), "{by_sync}");
    }
}

#[tokio::test]
async fn removing_a_key_also_ends_a_permission_that_a_replacement_had_stopped() {
    let vault = Vault::new();
    let stopped = vault.allow_openai(INSTALL, 2).await;
    vault.sql(&format!(
        "UPDATE fleet_secret_grant_use SET entry_replaced = 1 WHERE grant_id = '{}'",
        stopped.id
    ));
    assert_eq!(vault.replace(NEXT), json!({}));
    assert_eq!(vault.listed(), [stopped.id.as_str()]);
    assert!(local_intents(&vault.store).is_empty());
    vault.remove(provider("openai").default_id);
    assert!(vault.listed().is_empty());
    assert_eq!(local_intents(&vault.store).len(), 1);
    assert_eq!(vault.status(&openai_call(INSTALL), NOW), "ended");
}

#[tokio::test]
async fn a_key_removal_that_is_rolled_back_leaves_the_permission_and_no_revoke() {
    let vault = Vault::new();
    let grant = vault.allow_openai(INSTALL, 2).await;
    // The audit row is written after the key's permissions have ended.
    vault.sql(
        "CREATE TRIGGER reject_removal BEFORE INSERT ON audit_log WHEN NEW.op = 'remove'
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    );
    let removed = vault.store.remove_audited(
        provider("openai").default_id,
        AuditCtx::admin(AuditOp::Remove),
    );
    assert!(removed.is_err());
    assert!(local_intents(&vault.store).is_empty());
    assert_eq!(vault.listed(), [grant.id.as_str()]);
    assert_eq!(vault.release(&openai_call(INSTALL)).await.unwrap(), OLD);
}

#[tokio::test]
async fn before_the_switch_removing_a_key_queues_no_revoke() {
    let vault = Vault::new();
    vault.allow_openai(INSTALL, 2).await;
    vault.sql("UPDATE secret_permission_state SET mode = 'forwarded'");
    vault.remove(provider("openai").default_id);
    assert!(local_intents(&vault.store).is_empty());
}
