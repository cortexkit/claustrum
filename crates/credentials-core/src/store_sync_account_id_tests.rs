use super::*;
use crate::store::{
    flow_entries::EntryFlowError, store_agent_secrets::approve_openai_automation, EntryFlowUse,
    SyncResolve,
};
use crate::sync_seal::CREDENTIAL_LINEAGE_CAPABILITY;
use crate::{store::taxonomy_tests::rig, sync_seal::PublicKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};

const ID: &str = "apikey:cloudflare-workers-ai:work";
const OTHER: &str = "apikey:openai";
const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
const SECOND: &str = "fedcba9876543210fedcba9876543210";
const STREAM: &str = "3333333333333333333333333333333333333333333333333333333333333333";

struct Vault {
    _root: crate::test_support::TestTempDir,
    store: EncryptedStore,
    key: PublicKey,
    /// Both the hub address and the fingerprint.
    box_id: String,
}

fn vault(seed: u8) -> Vault {
    let (root, store) = rig("sync-account-id", seed);
    let key = store.ensure_sync_key().unwrap();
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
    Vault {
        _root: root,
        store,
        key,
        box_id: format!("{seed:032x}"),
    }
}

fn pair() -> (Vault, Vault) {
    let (a, b) = (vault(61), vault(62));
    for (vault, peer) in [(&a, &b), (&b, &a)] {
        vault
            .store
            .record_verified_sync_target(&peer.target(), None, || true)
            .unwrap();
        vault.sees(peer, &[ACCOUNT_ID_CAPABILITY]);
    }
    (a, b)
}

fn declare_lineage(vaults: &[&Vault]) {
    for vault in vaults {
        let mut features = Vec::new();
        for peer in vaults.iter().filter(|peer| peer.box_id != vault.box_id) {
            vault
                .store
                .record_verified_sync_target(&peer.target(), None, || true)
                .unwrap();
            features.push((
                peer.box_id.clone(),
                STREAM.into(),
                vec![
                    ACCOUNT_ID_CAPABILITY.into(),
                    CREDENTIAL_LINEAGE_CAPABILITY.into(),
                ],
            ));
        }
        vault
            .store
            .record_sync_peer_features(features, || true)
            .unwrap();
    }
}

fn replace_openai(vault: &Vault, bytes: &str) -> Value {
    let items = vault.store.sync_items_for("credential", OTHER).unwrap();
    let (_, pins) = vault
        .store
        .replace_login_key_reviewed(
            OTHER,
            &record(bytes, None),
            "fixture",
            items.as_deref(),
            &[],
        )
        .unwrap();
    let mut reply = json!({});
    pins.report(&mut reply);
    reply
}

async fn automation_key(vault: &Vault, flow: &EntryFlowUse) -> Result<Vec<u8>, EntryFlowError> {
    let reply = vault
        .store
        .use_flow_entry(flow, crate::catalog::PROVIDER_CATALOG, || 1_700_000_000_000)
        .await?;
    Ok(URL_SAFE_NO_PAD
        .decode(reply["key_b64url"].as_str().unwrap())
        .unwrap())
}

#[tokio::test]
async fn credential_lineage_carries_on_both_vaults_when_a_peer_replaces_an_imported_key() {
    let (a, b) = pair();
    declare_lineage(&[&a, &b]);
    a.create(OTHER, "original", None);
    let a_flow = approve_openai_automation(&a.store);
    let initial = a.send(&b).unwrap();
    let origin = &initial["items"][0]["item_id"];
    assert!(value(&initial, OTHER).get("lineage").is_none());
    let b_flow = approve_openai_automation(&b.store);
    assert_eq!(automation_key(&a, &a_flow).await.unwrap(), b"original");
    assert_eq!(automation_key(&b, &b_flow).await.unwrap(), b"original");
    let incarnation = a.store.credential_incarnation(OTHER).unwrap();

    assert_eq!(
        replace_openai(&b, "replacement"),
        json!({"automations_kept":1})
    );
    assert_eq!(automation_key(&b, &b_flow).await.unwrap(), b"replacement");
    let published = b.send(&a).unwrap();
    assert_ne!(&published["items"][0]["item_id"], origin);
    assert_eq!(&value(&published, OTHER)["lineage"], origin);
    assert_eq!(automation_key(&a, &a_flow).await.unwrap(), b"replacement");
    assert_eq!(a.store.credential_incarnation(OTHER).unwrap(), incarnation);
    assert_eq!(
        a.store
            .read_audit(None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "flow_pins_carried")
            .count(),
        1
    );
}

#[tokio::test]
async fn credential_lineage_does_not_carry_for_delete_and_create_in_one_list() {
    let (a, b) = pair();
    declare_lineage(&[&a, &b]);
    a.create(OTHER, "original", None);
    let a_flow = approve_openai_automation(&a.store);
    let initial = a.send(&b).unwrap();
    let b_flow = approve_openai_automation(&b.store);
    assert_eq!(automation_key(&b, &b_flow).await.unwrap(), b"original");

    let items = b.store.sync_items_for("credential", OTHER).unwrap();
    b.store
        .remove_audited_with_review(
            OTHER,
            AuditCtx::admin(AuditOp::Remove),
            SyncChangeReview::Person(items.as_deref()),
            IncarnationFence::NONE,
        )
        .unwrap();
    b.create(OTHER, "different key", None);
    assert_eq!(
        automation_key(&b, &b_flow).await,
        Err(EntryFlowError::CredentialReplaced)
    );
    let published = b.send(&a).unwrap();
    assert!(published["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|note| note["item_id"] == initial["items"][0]["item_id"]));
    assert!(value(&published, OTHER).get("lineage").is_none());
    assert_eq!(
        a.store.get(OTHER).unwrap().payload.expose(),
        b"different key"
    );
    assert_eq!(
        automation_key(&a, &a_flow).await,
        Err(EntryFlowError::CredentialReplaced)
    );
}

#[tokio::test]
async fn credential_lineage_does_not_carry_when_an_independent_key_wins() {
    let (a, b) = pair();
    declare_lineage(&[&a, &b]);
    a.create(OTHER, "first key", None);
    b.create(OTHER, "independent key", None);
    let flow = approve_openai_automation(&a.store);
    let incoming = b.send(&a).unwrap();
    assert_eq!(automation_key(&a, &flow).await.unwrap(), b"first key");
    let items = a
        .store
        .sync_items_for("credential", OTHER)
        .unwrap()
        .unwrap();
    a.store
        .resolve_sync_candidate(
            &SyncResolve {
                id: format!("credential:{OTHER}"),
                keep: incoming["items"][0]["item_id"].as_str().unwrap().into(),
                candidates: Some(items),
            },
            "fixture",
        )
        .unwrap();
    assert_eq!(
        a.store.get(OTHER).unwrap().payload.expose(),
        b"independent key"
    );
    assert_eq!(
        automation_key(&a, &flow).await,
        Err(EntryFlowError::CredentialReplaced)
    );
}

#[tokio::test]
async fn credential_lineage_can_skip_an_intermediate_value_but_not_a_deletion() {
    for successor_first in [true, false] {
        let (a, b) = pair();
        let c = vault(63);
        declare_lineage(&[&a, &b, &c]);
        a.create(OTHER, "original", None);
        let flow = approve_openai_automation(&a.store);
        let first = a.send(&b).unwrap();
        let origin = &first["items"][0]["item_id"];
        replace_openai(&b, "intermediate");
        let second = b.send(&c).unwrap();
        assert_eq!(&value(&second, OTHER)["lineage"], origin);
        replace_openai(&c, "successor");
        c.send(&b).unwrap();
        assert_eq!(b.store.get(OTHER).unwrap().payload.expose(), b"successor");

        if successor_first {
            let successor = c.send(&a).unwrap();
            assert_eq!(&value(&successor, OTHER)["lineage"], origin);
        }
        // B has stopped sending its intermediate item. The note for A's item
        // alone cannot tell A if it should wait for another value.
        let notes = b.send(&a).unwrap();
        assert_eq!(notes["items"], json!([]));
        assert!(notes["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| &note["item_id"] == origin));
        if successor_first {
            assert_eq!(automation_key(&a, &flow).await.unwrap(), b"successor");
        } else {
            assert!(matches!(a.store.get(OTHER), Err(StoreOpError::NotFound)));
            c.send(&a).unwrap();
            assert_eq!(a.store.get(OTHER).unwrap().payload.expose(), b"successor");
            assert_eq!(
                automation_key(&a, &flow).await,
                Err(EntryFlowError::CredentialReplaced)
            );
        }
    }
}

#[tokio::test]
async fn credential_lineage_is_omitted_for_older_peers_but_the_same_item_still_carries() {
    let (a, b) = pair();
    a.create(OTHER, "original", None);
    let first = a.send(&b).unwrap();
    let flow = approve_openai_automation(&b.store);
    replace_openai(&a, "same item");
    live::UNREADABLE_MEMBER.set(Some("lineage"));
    let published = a.send(&b).unwrap();
    live::UNREADABLE_MEMBER.set(None);
    assert_eq!(
        first["items"][0]["item_id"],
        published["items"][0]["item_id"]
    );
    assert!(value(&published, OTHER).get("lineage").is_none());
    assert_eq!(automation_key(&b, &flow).await.unwrap(), b"same item");

    let a_flow = approve_openai_automation(&a.store);
    replace_openai(&b, "new item on a peer");
    let published = b.send(&a).unwrap();
    assert!(value(&published, OTHER).get("lineage").is_none());
    assert_eq!(
        a.store.get(OTHER).unwrap().payload.expose(),
        b"new item on a peer"
    );
    assert_eq!(
        automation_key(&a, &a_flow).await,
        Err(EntryFlowError::CredentialReplaced)
    );
}

fn record(payload: &str, account_id: Option<&str>) -> VaultRecord {
    VaultRecord::new_static(
        CredentialKind::ApiKey,
        "fixture",
        payload.as_bytes().to_vec(),
        None,
    )
    .with_identity(identity(account_id))
}

fn identity(account_id: Option<&str>) -> RecordIdentity {
    RecordIdentity {
        account_id: account_id.map(str::to_owned),
        ..Default::default()
    }
}

impl Vault {
    fn target(&self) -> SyncWriteTarget<'_> {
        SyncWriteTarget {
            fingerprint: &self.box_id,
            stream_key: STREAM,
            box_id: &self.box_id,
            key: &self.key,
        }
    }

    fn sees(&self, peer: &Vault, capabilities: &[&str]) {
        let capabilities = capabilities.iter().map(|name| (*name).into()).collect();
        self.store
            .record_sync_peer_features(
                vec![(peer.box_id.clone(), STREAM.into(), capabilities)],
                || true,
            )
            .unwrap();
    }

    fn create(&self, id: &str, payload: &str, account_id: Option<&str>) {
        self.store.create(id, &record(payload, account_id)).unwrap();
    }

    fn set_account(&self, account_id: &str) {
        self.store
            .set_identity_audited(
                ID,
                identity(Some(account_id)),
                AuditCtx::admin(AuditOp::SetIdentity),
            )
            .unwrap();
    }

    fn set_categories(&self, category: &str) {
        self.store
            .set_categories_audited(
                ID,
                SetCategoryMode::Set,
                &[category.to_owned()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
    }

    fn account(&self, id: &str) -> Option<String> {
        self.store.get(id).unwrap().identity.account_id
    }

    fn row_version(&self) -> u64 {
        self.store.get(ID).unwrap().record_version
    }

    /// Item id and version of this vault's own items of the Cloudflare key.
    fn owned(&self) -> Vec<(String, u64)> {
        self.store
            .with_raw_conn(|conn| {
                let mut stmt =
                    conn.prepare("SELECT item_id, version FROM sync_owned_items WHERE name = ?1")?;
                let rows = stmt.query_map([ID], |r| Ok((r.get(0)?, get_sql_uint(r, 1)?)))?;
                rows.collect()
            })
            .unwrap()
    }

    /// Turn the own item into one that a vault from before the member wrote.
    fn make_item_old(&self) {
        let (item, version) = self.owned().pop().unwrap();
        self.store
            .fenced_write(|tx| {
                let blob: Vec<u8> = tx.query_row(
                    "SELECT envelope FROM sync_owned_items WHERE item_id = ?1",
                    [&item],
                    |r| r.get(0),
                )?;
                let name = ItemName {
                    domain: Domain::Credential,
                    id: ID.into(),
                };
                let (bytes, _) =
                    live::open_owned_value(&self.store.key, &item, &name, version, &blob).unwrap();
                let mut value: Value = serde_json::from_slice(&bytes).unwrap();
                assert!(value
                    .as_object_mut()
                    .unwrap()
                    .remove("account_id")
                    .is_some());
                let bytes = serde_json::to_vec(&value).unwrap();
                let blob =
                    seal_owned_value(&self.store.key, name.as_name(), &item, version, &bytes)?;
                tx.execute(
                    "UPDATE sync_owned_items SET envelope = ?2 WHERE item_id = ?1",
                    params![item, blob],
                )
            })
            .unwrap();
    }

    /// One round of the sync writer towards `peer`. `None` when there is nothing new.
    fn send(&self, peer: &Vault) -> Option<Value> {
        let recipients = [(peer.box_id.as_str(), STREAM, peer.box_id.as_str())];
        self.store
            .prepare_sync_publish(&recipients, |_, _, _| true, || true)
            .unwrap();
        self.deliver(peer)
    }

    fn deliver(&self, peer: &Vault) -> Option<Value> {
        let write = self
            .store
            .prepare_sync_write(
                &peer.target(),
                &self.box_id,
                &self.key.key_id(),
                true,
                false,
            )
            .unwrap()?;
        let _reserved = self
            .store
            .reserve_sync_write(&peer.target(), &self.box_id, &write)
            .unwrap()
            .unwrap();
        self.store
            .record_sync_delivery(&peer.target(), &self.box_id, &write)
            .unwrap();
        let list: Value = serde_json::from_slice(write.plaintext()).unwrap();
        assert_eq!(self.apply_at(peer, &list), SyncApplyOutcome::Applied);
        Some(list)
    }

    fn apply_at(&self, peer: &Vault, list: &Value) -> SyncApplyOutcome {
        let generation = list["generation"].as_str().unwrap().parse().unwrap();
        peer.store
            .apply_current_sync_list(
                &SyncReadContext {
                    fingerprint: &self.box_id,
                    stream_key: STREAM,
                    writer_box: &self.box_id,
                    own_box: &peer.box_id,
                    generation,
                },
                &serde_json::to_vec(list).unwrap(),
                || true,
            )
            .unwrap()
            .unwrap()
    }
}

/// Exchange lists until neither vault has anything new to say.
fn settle(a: &Vault, b: &Vault) {
    for _ in 0..12 {
        let sent = [a.send(b), b.send(a)];
        if sent.iter().all(Option::is_none) {
            return;
        }
    }
    panic!("the two vaults keep answering each other");
}

fn value<'a>(list: &'a Value, id: &str) -> &'a Value {
    let items = list["items"].as_array().unwrap();
    let mut of_id = items.iter().filter(|item| item["name"]["id"] == id);
    let item = of_id.next().unwrap();
    assert!(of_id.next().is_none());
    &item["value"]
}

fn incoming(from: &Vault, generation: u64, items: &[(&str, u64, Value)]) -> Value {
    let items: Vec<_> = items
        .iter()
        .enumerate()
        .map(|(index, (id, version, value))| {
            json!({"item_id":format!("{:032x}", index + 1),"owner":from.box_id,
                "name":{"domain":"credential","id":id},"version":version,"created_at_ms":10,
                "value":value})
        })
        .collect();
    json!({"kind":"list","generation":generation.to_string(),"items":items,"notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}})
}

fn api_key(payload: &str, account_id: Option<Value>) -> Value {
    let mut value = json!({"kind":"api_key","payload":STANDARD.encode(payload),"provider_ids":[]});
    if let Some(account_id) = account_id {
        value["account_id"] = account_id;
    }
    value
}

#[test]
fn first_synced_version_of_an_admin_create_carries_provider_defaults() {
    use crate::admin_approval::ApprovalContext;
    use crate::admin_ops::{apply, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1};

    let (a, b) = pair();
    settle(&a, &b);
    apply(
        &a.store,
        AdminOpBody::Store {
            v: ADMIN_OP_SCHEMA_V1,
            id: OTHER.into(),
            record: Box::new(record("key", None)),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::Create,
            items: None,
            this_computer_only: None,
        },
        "operator",
        ApprovalContext::Exempt,
    )
    .unwrap();
    let list = a.send(&b).unwrap();
    assert_eq!(
        value(&list, OTHER)["provider_ids"],
        json!(["openai-platform"])
    );
    assert_eq!(list["items"][0]["version"], 1);
    assert_eq!(b.store.provider_ids(OTHER).unwrap(), ["openai-platform"]);
}

#[test]
fn a_synced_cloudflare_key_has_its_account_id_on_the_second_vault() {
    let (a, b) = pair();
    a.create(ID, "key", Some(ACCOUNT));
    let list = a.send(&b).unwrap();
    assert_eq!(value(&list, ID)["account_id"], ACCOUNT);
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));
}

#[test]
fn relay_own_credentials_never_publish_or_accept_a_peer_copy() {
    let (a, b) = pair();
    let source = crate::store::RelaySource::Github;
    let own = source.own_id();
    let payload = format!(
        "ckwr_{}.{}.k.{}.{}",
        "1".repeat(26),
        "2".repeat(26),
        "A".repeat(43),
        "A".repeat(43)
    );
    a.store
        .relay_write_own(source, None, payload.into_bytes())
        .unwrap();
    a.create(OTHER, "control", None);
    let list = a.send(&b).unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(value(&list, OTHER).is_object());
    assert!(matches!(b.store.get(own), Err(StoreOpError::NotFound)));

    let (a, b) = pair();
    let mut opaque = api_key("legacy-copy", None);
    opaque["kind"] = json!("opaque");
    let hostile = incoming(
        &a,
        1,
        &[(own, 1, opaque.clone()), (source.shared_id(), 1, opaque)],
    );
    assert_eq!(a.apply_at(&b, &hostile), SyncApplyOutcome::Applied);
    assert!(b.store.get(source.shared_id()).is_ok());
    assert!(matches!(b.store.get(own), Err(StoreOpError::NotFound)));
}

#[test]
fn only_a_key_whose_login_asks_for_an_account_id_carries_it() {
    let (a, b) = pair();
    a.create(OTHER, "key", Some(ACCOUNT));
    a.create(ID, "without", None);
    a.create(
        "apikey:cloudflare-workers-ai",
        "misnamed",
        Some("not-an-id"),
    );
    let list = a.send(&b).unwrap();
    let members = |id: &str| -> Vec<String> {
        value(&list, id)
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    let before = ["categories", "kind", "payload", "provider_ids"];
    assert_eq!(members(OTHER), before);
    assert_eq!(members(ID), before);
    // A stored label of another shape must not make the other vaults refuse the list.
    assert_eq!(members("apikey:cloudflare-workers-ai"), before);
    assert_eq!(b.account(OTHER), None);
}

#[test]
fn an_account_id_that_login_would_refuse_waits_and_is_not_stored() {
    let waits = |id: &str, account_id: Value| {
        let (a, b) = pair();
        let list = incoming(&a, 1, &[(id, 1, api_key("key", Some(account_id)))]);
        assert_eq!(a.apply_at(&b, &list), SyncApplyOutcome::Applied);
        assert!(matches!(b.store.get(id), Err(StoreOpError::NotFound)));
        let conditions = b.store.active_sync_conditions().unwrap();
        assert!(conditions.contains(live::UPDATE_NEEDED));
    };
    for bad in [
        json!(""),
        json!(ACCOUNT[1..]),
        json!(format!("{ACCOUNT}0")),
        json!(ACCOUNT.to_uppercase()),
        json!(7),
    ] {
        waits(ID, bad);
    }
    waits(OTHER, json!(ACCOUNT));
    waits("apikey:not-in-the-catalog", json!(ACCOUNT));
    let (a, b) = pair();
    let list = incoming(&a, 1, &[(ID, 1, api_key("key", Some(json!(ACCOUNT))))]);
    assert_eq!(a.apply_at(&b, &list), SyncApplyOutcome::Applied);
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));
}

#[test]
fn a_name_that_waits_for_an_update_gets_no_account_id_published() {
    let (a, b) = pair();
    // This row knows its account id, and its item from an older vault doesn't.
    b.create(ID, "key", Some(ACCOUNT));
    b.make_item_old();
    let before = b.owned();
    let mut newer = api_key("other key", None);
    newer["label"] = json!("from a newer vault");
    live::UNREADABLE_MEMBER.set(Some("label"));
    let list = incoming(&a, 1, &[(ID, 1, newer)]);
    assert_eq!(a.apply_at(&b, &list), SyncApplyOutcome::Applied);

    b.send(&a);
    assert_eq!(b.owned(), before, "it waits with the name");
    let refused = b.store.set_identity_audited(
        ID,
        identity(Some(SECOND)),
        AuditCtx::admin(AuditOp::SetIdentity),
    );
    assert!(matches!(refused, Err(StoreOpError::SyncUpdateNeeded)));
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));

    live::UNREADABLE_MEMBER.set(None);
    b.send(&a);
    assert_ne!(b.owned(), before, "after the update it is published");
}

#[test]
fn a_changed_account_id_alone_makes_a_new_row_version() {
    let (a, b) = pair();
    a.create(ID, "key", Some(ACCOUNT));
    settle(&a, &b);
    let (item, _) = a.owned().pop().unwrap();
    let before = b.row_version();
    a.set_account(SECOND);
    assert_eq!(a.owned(), [(item, 2)]);
    settle(&a, &b);
    assert_eq!(b.account(ID).as_deref(), Some(SECOND));
    assert_eq!(b.row_version(), before + 1);
}

#[test]
fn another_account_id_leaves_nothing_of_the_former_account() {
    let (a, b) = pair();
    a.create(ID, "key", Some(ACCOUNT));
    settle(&a, &b);
    let former = RecordIdentity {
        org_name: Some("Former company".into()),
        ..identity(Some(ACCOUNT))
    };
    b.store
        .set_identity_audited(ID, former.clone(), AuditCtx::admin(AuditOp::SetIdentity))
        .unwrap();
    settle(&a, &b);
    assert_eq!(b.store.get(ID).unwrap().identity, former);
    a.set_account(SECOND);
    settle(&a, &b);
    assert_eq!(b.store.get(ID).unwrap().identity, identity(Some(SECOND)));
}

#[test]
fn an_item_without_the_account_id_clears_it_only_with_another_key() {
    let (a, b) = pair();
    let receive = |generation: u64, value: Value| {
        let list = incoming(&a, generation, &[(ID, generation, value)]);
        assert_eq!(a.apply_at(&b, &list), SyncApplyOutcome::Applied);
    };
    receive(1, api_key("key", Some(json!(ACCOUNT))));
    let version = b.row_version();
    receive(2, api_key("key", None));
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));
    assert_eq!(b.row_version(), version, "nothing changed");
    let mut labelled = api_key("key", None);
    labelled["label"] = json!("work");
    receive(3, labelled);
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));
    assert_eq!(b.row_version(), version + 1);
    receive(4, api_key("another key", None));
    assert_eq!(b.account(ID), None);
}

#[test]
fn an_already_synced_key_gets_its_account_id_without_a_person() {
    let (a, b) = pair();
    a.create(ID, "key", Some(ACCOUNT));
    a.make_item_old();
    let (item, version) = a.owned().pop().unwrap();
    // What `b` got before the update: the item as it was, without a repair before it.
    let list = a.deliver(&b).unwrap();
    assert!(value(&list, ID).get("account_id").is_none());
    assert_eq!(b.account(ID), None);
    let row = a.row_version();

    a.send(&b).unwrap();
    assert_eq!(a.owned(), [(item.clone(), version + 1)]);
    assert_eq!(a.row_version(), row, "the row itself was right already");
    settle(&a, &b);
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));
    assert_eq!(a.owned(), [(item, version + 1)]);
    assert!(b.owned().is_empty());
}

#[test]
fn two_vaults_that_know_the_same_account_id_settle_on_one_item() {
    let (a, b) = pair();
    for vault in [&a, &b] {
        vault.create(ID, "key", Some(ACCOUNT));
        vault.make_item_old();
    }
    settle(&a, &b);
    let owned = [a.owned(), b.owned()].concat();
    assert_eq!(owned.len(), 1, "{owned:?}");
    let rows = (a.row_version(), b.row_version());
    // Later rounds, as after any other change, leave the key alone.
    for vault in [&a, &b] {
        vault.create(&format!("{OTHER}:{}", vault.box_id), "unrelated", None);
        settle(&a, &b);
    }
    assert_eq!([a.owned(), b.owned()].concat(), owned);
    assert_eq!((a.row_version(), b.row_version()), rows);
    for vault in [&a, &b] {
        assert_eq!(vault.account(ID).as_deref(), Some(ACCOUNT));
    }
}

#[test]
fn an_owner_without_the_account_id_learns_it_and_keeps_its_own_edit() {
    let (a, b) = pair();
    a.create(ID, "key", None);
    settle(&a, &b);
    b.set_account(ACCOUNT);
    // The owner publishes a later version before it hears of the account id.
    a.set_categories("monitoring");
    a.send(&b).unwrap();
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));
    settle(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(vault.account(ID).as_deref(), Some(ACCOUNT));
        assert_eq!(vault.store.categories(ID).unwrap(), ["monitoring"]);
    }
}

#[test]
fn of_two_account_ids_for_one_key_the_earliest_items_wins() {
    let (a, b) = pair();
    a.create(ID, "key", Some(ACCOUNT));
    b.create(ID, "key", Some(SECOND));
    b.store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE sync_owned_items SET created_at_ms = created_at_ms + 1000",
                [],
            )
        })
        .unwrap();
    settle(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(vault.account(ID).as_deref(), Some(ACCOUNT));
        assert!(vault
            .store
            .sync_conflict_for("credential", ID)
            .unwrap()
            .is_none());
    }
}

#[test]
fn a_repair_does_not_choose_between_two_keys_of_one_name() {
    let (a, b) = pair();
    a.create(ID, "key", Some(ACCOUNT));
    b.create(ID, "another key", Some(SECOND));
    a.make_item_old();
    b.make_item_old();
    settle(&a, &b);
    for (vault, account_id) in [(&a, ACCOUNT), (&b, SECOND)] {
        assert_eq!(vault.account(ID).as_deref(), Some(account_id));
        assert_eq!(vault.owned().len(), 1);
        assert_eq!(vault.owned()[0].1, 2);
        let conflict = vault.store.sync_conflict_for("credential", ID).unwrap();
        assert_eq!(conflict.unwrap().candidates.len(), 2);
    }
    a.set_account(SECOND);
    settle(&a, &b);
    let conflict = b.store.sync_conflict_for("credential", ID).unwrap();
    assert_eq!(conflict.unwrap().candidates.len(), 2);
}

#[test]
fn a_vault_that_does_not_declare_the_member_gets_the_key_without_it() {
    let (a, b) = pair();
    a.sees(&b, &[]);
    a.create(ID, "key", Some(ACCOUNT));
    let list = a.send(&b).unwrap();
    assert!(value(&list, ID).get("account_id").is_none());
    assert_eq!(b.account(ID), None);
    let owned = a.owned();

    // After its update the same version arrives with the member. That is no broken history.
    a.sees(&b, &[ACCOUNT_ID_CAPABILITY]);
    let list = a.send(&b).unwrap();
    assert_eq!(value(&list, ID)["account_id"], ACCOUNT);
    assert_eq!(a.owned(), owned);
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));

    // Another account id at the same version still is one.
    let mut forged = list.clone();
    forged["generation"] = json!("9");
    forged["items"][0]["value"]["account_id"] = json!(SECOND);
    assert_eq!(
        a.apply_at(&b, &forged),
        SyncApplyOutcome::Rejected(SyncRejection::HistoryRegressed)
    );

    a.sees(&b, &[]);
    let list = a.send(&b).unwrap();
    assert!(value(&list, ID).get("account_id").is_none());
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));
}

#[test]
fn an_owner_that_does_not_declare_the_member_is_not_replaced_by_the_repair() {
    let (a, b) = pair();
    a.create(ID, "key", None);
    settle(&a, &b);
    let (item, _) = a.owned().pop().unwrap();
    b.sees(&a, &[]);
    b.store
        .fenced_write(|tx| {
            // As after an own login of the same key, which had nothing to publish then.
            let mut record = record("key", Some(ACCOUNT));
            record.record_version = 2;
            let blob = b.store.seal_record(ID, &record).unwrap();
            tx.execute(
                "UPDATE credentials SET record_version = 2, envelope = ?2 WHERE credential_id = ?1",
                params![ID, blob],
            )
        })
        .unwrap();
    settle(&a, &b);
    assert!(b.owned().is_empty());
    assert_eq!(a.owned()[0].0, item);
    assert_eq!(b.account(ID).as_deref(), Some(ACCOUNT));

    // Once the owner is up to date, it gets the account id.
    b.sees(&a, &[ACCOUNT_ID_CAPABILITY]);
    settle(&a, &b);
    assert_eq!(a.account(ID).as_deref(), Some(ACCOUNT));
}
