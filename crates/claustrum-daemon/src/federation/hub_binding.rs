//! Join Callosum's two local views before using a computer's hub address or keys.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use credentials_core::{
    federation::is_lower_hex_16_bytes,
    recovery::ConfirmedRecoveryKeyState,
    signing::public_key_ed25519,
    store::{EncryptedStore, StoreOpError},
};
use serde_json::{json, Value};
use tokio::sync::watch;

use super::{
    hub::Backoff,
    hub_work::{pem, SigningKeyCache},
    ingress::decode_public_key_hex,
    outbound::{management_surface, OutboundClient, RouteCall, ADMIN_OP_BUDGET},
    sharing::VaultSharingSnapshot,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HubBinding {
    pub(crate) member_id: String,
    pub(crate) box_id: String,
    pub(crate) pairing_id: String,
    pub(crate) vault_transfer_x25519: Option<[u8; 32]>,
    pub(crate) fleet_record_ed25519: Option<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HubMember<'a> {
    Bound(&'a HubBinding),
    /// At least one view still lists the fingerprint, but it has no usable binding.
    Unmapped,
    /// Neither of the two available views lists the fingerprint.
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HubBindings {
    present: BTreeSet<String>,
    paired_computers: BTreeMap<String, String>,
    by_fingerprint: BTreeMap<String, HubBinding>,
    by_box: BTreeMap<String, String>,
    claimed_boxes: BTreeSet<String>,
    ambiguous_boxes: BTreeSet<String>,
}

impl HubBindings {
    /// The peer-key read and watch both carry a full `peers` array. A refusal or
    /// malformed roster is not a successful, empty view and cannot prove unpairing.
    pub(crate) fn join(
        own_box: &str,
        paired: &VaultSharingSnapshot,
        peer_keys: &Value,
    ) -> Option<Self> {
        if !is_lower_hex_16_bytes(own_box) {
            return None;
        }
        let mut peers = BTreeMap::new();
        let mut boxes = BTreeMap::new();
        for peer in peer_keys.get("peers")?.as_array()? {
            let fingerprint = peer.get("fingerprint")?.as_str()?;
            if !is_lower_hex_16_bytes(fingerprint) || peers.insert(fingerprint, peer).is_some() {
                return None;
            }
            // A duplicate box is ambiguous even if the other claimant is not mappable.
            if let Some(box_id) = machine_id(peer) {
                *boxes.entry(box_id).or_insert(0usize) += 1;
            }
        }

        let mut joined = Self {
            present: paired
                .devices
                .iter()
                .map(|(fingerprint, _)| fingerprint.clone())
                .chain(peers.keys().map(|fp| (*fp).to_string()))
                .collect(),
            paired_computers: paired.computers.iter().cloned().collect(),
            by_fingerprint: BTreeMap::new(),
            by_box: BTreeMap::new(),
            claimed_boxes: boxes.keys().map(|box_id| (*box_id).to_string()).collect(),
            ambiguous_boxes: boxes
                .iter()
                .filter(|(_, count)| **count > 1)
                .map(|(box_id, _)| (*box_id).to_string())
                .collect(),
        };
        for (fingerprint, pairing_id) in &paired.computers {
            let Some(peer) = peers.get(fingerprint.as_str()) else {
                continue;
            };
            if peer.get("class").and_then(Value::as_str) != Some("computer")
                || peer.get("pairing_id").and_then(Value::as_str) != Some(pairing_id)
            {
                continue;
            }
            let Some(box_id) = machine_id(peer)
                .filter(|box_id| *box_id != own_box && boxes.get(box_id) == Some(&1))
            else {
                continue;
            };
            joined
                .by_box
                .insert(box_id.to_string(), fingerprint.clone());
            joined.by_fingerprint.insert(
                fingerprint.clone(),
                HubBinding {
                    member_id: format!("fed-computer:{fingerprint}"),
                    box_id: box_id.to_string(),
                    pairing_id: pairing_id.clone(),
                    vault_transfer_x25519: announced_key(peer, "vault_transfer_x25519"),
                    fleet_record_ed25519: announced_key(peer, "fleet_record_ed25519"),
                },
            );
        }
        Some(joined)
    }

    pub(crate) fn member(&self, member_id: &str) -> HubMember<'_> {
        let Some(fingerprint) = member_id
            .strip_prefix("fed-computer:")
            .filter(|fp| is_lower_hex_16_bytes(fp))
        else {
            return HubMember::Unmapped;
        };
        match self.by_fingerprint.get(fingerprint) {
            Some(binding) => HubMember::Bound(binding),
            None if self.present.contains(fingerprint) => HubMember::Unmapped,
            None => HubMember::Absent,
        }
    }

    pub(crate) fn by_box(&self, box_id: &str) -> Option<&HubBinding> {
        self.by_fingerprint.get(self.by_box.get(box_id)?)
    }

    pub(crate) fn bindings(&self) -> impl Iterator<Item = &HubBinding> {
        self.by_fingerprint.values()
    }

    pub(super) fn paired_computer_count(&self) -> usize {
        self.paired_computers.len()
    }

    pub(super) fn matches_pairings(&self, pairings: &VaultSharingSnapshot) -> bool {
        self.paired_computers.len() == pairings.computers.len()
            && pairings.computers.iter().all(|(fingerprint, pairing)| {
                self.paired_computers.get(fingerprint) == Some(pairing)
            })
    }

    pub(super) fn box_is_ambiguous(&self, box_id: &str) -> bool {
        self.ambiguous_boxes.contains(box_id)
    }

    pub(super) fn box_is_claimed(&self, box_id: &str) -> bool {
        self.claimed_boxes.contains(box_id)
    }
}

/// Join the sharing loop's paired-device snapshots with the full peer-key notices.
/// A terminated stream invalidates its half; it does not prove nobody is paired.
#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn run_binding_feed(
    own_box: &str,
    client: OutboundClient,
    pairings: watch::Receiver<Option<Arc<VaultSharingSnapshot>>>,
    joined: watch::Sender<Option<HubBindings>>,
) {
    run_binding_feed_observing(own_box, client, pairings, joined, None).await;
}

/// Use the vault's active signing record, not a local or peer key-history row.
#[allow(dead_code, reason = "transfer routes are not registered yet")]
pub(crate) fn transfer_local_facts(
    store: &EncryptedStore,
) -> Result<crate::recovery_transfer::LocalFacts, StoreOpError> {
    let generation = store.recovery_transfer_generation()?;
    let removed = store.removed_from_account()?;
    let fleet = store
        .fleet_current_id()
        .map_err(|error| StoreOpError::Store(error.code().into()))?;
    let member = store.federation_self_member()?.unwrap_or_default();
    let key_id = if let Some(key) = SigningKeyCache::default().read(store)? {
        public_key_ed25519(pem(&key.record)?)
            .map_err(|_| StoreOpError::Encode("fleet record signing key".into()))?
            .key_id
    } else {
        String::new()
    };
    // The receiver may explicitly replace an unreadable local recovery row. No
    // recovery-key ID can be used by the giver unless the read actually succeeded.
    let recovery_key_id = match store.confirmed_recovery_key_state() {
        Ok(ConfirmedRecoveryKeyState::Readable(id)) => Some(id),
        Ok(ConfirmedRecoveryKeyState::NoKey | ConfirmedRecoveryKeyState::Unreadable(_)) => None,
        Err(_) => return Err(StoreOpError::Store("cannot read recovery state".into())),
    };
    if store.is_fenced_out() || store.recovery_transfer_generation()? != generation {
        return Err(StoreOpError::Store(
            "local transfer evidence changed".into(),
        ));
    }
    Ok(crate::recovery_transfer::LocalFacts {
        generation,
        member,
        fleet,
        public_key_id: key_id,
        removed,
        recovery_key_id,
    })
}

struct TransferPeerWatch<'a>(Option<&'a crate::recovery_transfer::PeerEvidence>);

impl Drop for TransferPeerWatch<'_> {
    fn drop(&mut self) {
        if let Some(transfer) = self.0 {
            transfer.peers_observed(None);
        }
    }
}

pub(crate) async fn run_binding_feed_observing(
    own_box: &str,
    client: OutboundClient,
    mut pairings: watch::Receiver<Option<Arc<VaultSharingSnapshot>>>,
    joined: watch::Sender<Option<HubBindings>>,
    transfer: Option<&crate::recovery_transfer::PeerEvidence>,
) {
    let _transfer_watch = TransferPeerWatch(transfer);
    if let Some(transfer) = transfer {
        transfer.set_box(own_box);
    }
    let mut backoff = Backoff::default();
    loop {
        let request = RouteCall {
            target: management_surface("callosum"),
            prelude: None,
            request: json!({"method":"callosum.peer_keys_watch", "params":{}}),
        };
        let subscription = tokio::select! {
            _ = joined.closed() => return,
            result = client.subscribe("callosum", request, ADMIN_OP_BUDGET) => result,
        };
        if let Ok(mut subscription) = subscription {
            let mut peer_keys = None;
            // A watch that is accepted but never starts would otherwise hold the
            // feed for ever, so its first notice has the setup budget.
            let first_notice_by = tokio::time::Instant::now() + ADMIN_OP_BUDGET;
            loop {
                let current = pairings
                    .borrow_and_update()
                    .clone()
                    .and_then(|paired| HubBindings::join(own_box, &paired, peer_keys.as_deref()?));
                client.set_watched_peer_keys(
                    &subscription,
                    current.as_ref().and(peer_keys.as_ref()).cloned(),
                );
                if current.is_some() {
                    backoff.reset();
                }
                replace_if_changed(&joined, current);
                tokio::select! {
                    _ = joined.closed() => return,
                    change = pairings.changed() => if change.is_err() {
                        replace_if_changed(&joined, None);
                        return;
                    },
                    result = subscription.next() => match result {
                        Ok(Some(value)) => {
                            let value = Arc::new(value);
                            if let Some(transfer) = transfer {
                                transfer.peers_observed(Some(Arc::clone(&value)));
                            }
                            peer_keys = Some(value);
                        },
                        _ => break,
                    },
                    _ = tokio::time::sleep_until(first_notice_by), if peer_keys.is_none() => break,
                }
            }
            client.set_watched_peer_keys(&subscription, None);
        }
        if let Some(transfer) = transfer {
            transfer.peers_observed(None);
        }
        replace_if_changed(&joined, None);
        tokio::select! {
            _ = joined.closed() => return,
            _ = tokio::time::sleep(backoff.next_delay()) => {},
        }
    }
}

fn replace_if_changed(joined: &watch::Sender<Option<HubBindings>>, current: Option<HubBindings>) {
    // `send_if_modified` takes the write lock even when nothing changes. Store
    // writers read this view while holding the SQLite writer, so a needless
    // write lock makes them wait for every reader; compare under a read first.
    // This task is the only sender, so the view cannot change in between.
    if *joined.borrow() == current {
        return;
    }
    joined.send_replace(current);
}

/// Pairing fingerprints by machine id, from one `callosum.peer_keys_read` reply. Signed
/// records name a computer by machine id, while member routes and the apps go by the
/// fingerprint. A machine id that two peers claim maps to neither.
pub(crate) fn computers_by_machine(peer_keys: &Value) -> BTreeMap<String, String> {
    let mut claims = BTreeMap::<String, Vec<&Value>>::new();
    let peers = peer_keys.get("peers").and_then(Value::as_array);
    for peer in peers.into_iter().flatten() {
        if let Some(machine) = machine_id(peer) {
            claims.entry(machine.to_owned()).or_default().push(peer);
        }
    }
    claims
        .into_iter()
        .filter_map(|(machine, peers)| {
            let [peer] = peers.as_slice() else {
                return None;
            };
            let fingerprint = peer.get("fingerprint")?.as_str()?;
            (peer.get("class")? == "computer" && is_lower_hex_16_bytes(fingerprint))
                .then(|| (machine, fingerprint.to_owned()))
        })
        .collect()
}

/// A shown grant needs a unique claim in both directions. Count each side on the raw
/// roster, before dropping ambiguous peers on either side.
pub(super) fn shown_computers_by_machine(peer_keys: &Value) -> Option<BTreeMap<String, String>> {
    shown_pairings(peer_keys).map(|roster| roster.unique)
}

pub struct ShownPairings {
    pub(crate) unique: BTreeMap<String, String>,
    ambiguous: BTreeSet<String>,
    complete: bool,
}

impl ShownPairings {
    pub(super) fn from_unique(unique: BTreeMap<String, String>) -> Self {
        Self {
            unique,
            ambiguous: BTreeSet::new(),
            complete: true,
        }
    }

    pub(super) fn pairing_ended(&self, machine: &str, fingerprint: &str) -> bool {
        match self.unique.get(machine) {
            Some(paired) => paired != fingerprint,
            None => self.complete && !self.ambiguous.contains(machine),
        }
    }
}

pub(super) fn shown_pairings(peer_keys: &Value) -> Option<ShownPairings> {
    if peer_keys.get("error").is_some() {
        return None;
    }
    let peers = peer_keys.get("peers")?.as_array()?;
    fn fingerprint(peer: &Value) -> Option<&str> {
        peer.get("fingerprint")
            .and_then(Value::as_str)
            .filter(|value| is_lower_hex_16_bytes(value))
    }
    let (mut machines, mut fingerprints) = (BTreeMap::new(), BTreeMap::new());
    for peer in peers {
        if let Some(machine) = machine_id(peer) {
            *machines.entry(machine).or_insert(0) += 1;
        }
        if let Some(key) = fingerprint(peer) {
            *fingerprints.entry(key).or_insert(0) += 1;
        }
    }
    let unique = peers
        .iter()
        .filter_map(|peer| {
            let machine = machine_id(peer)?;
            let key = fingerprint(peer)?;
            (peer.get("class")? == "computer" && machines[machine] == 1 && fingerprints[key] == 1)
                .then(|| (machine.to_owned(), key.to_owned()))
        })
        .collect::<BTreeMap<_, _>>();
    let ambiguous = machines
        .keys()
        .filter(|machine| !unique.contains_key(**machine))
        .map(|machine| (*machine).to_owned())
        .collect();
    let complete = peers
        .iter()
        .all(|peer| match peer.get("class").and_then(Value::as_str) {
            Some("computer") => machine_id(peer).is_some() && fingerprint(peer).is_some(),
            Some("phone") => true,
            _ => false,
        });
    Some(ShownPairings {
        unique,
        ambiguous,
        complete,
    })
}

fn machine_id(peer: &Value) -> Option<&str> {
    peer.get("machine_id")?
        .as_str()
        .filter(|box_id| is_lower_hex_16_bytes(box_id))
}

fn announced_key(peer: &Value, kind: &str) -> Option<[u8; 32]> {
    decode_public_key_hex(
        peer.get("key_record")?
            .get("keys")?
            .get(kind)?
            .get("pub")?
            .as_str()?,
    )
}

#[cfg(test)]
mod tests {
    use super::{super::sharing::decode_snapshot, *};
    use serde_json::json;

    const OWN_BOX: &str = "00000000000000000000000000000000";
    const BOX: &str = "fedcba9876543210fedcba9876543210";
    const NEW_BOX: &str = "11111111111111111111111111111111";
    const FP: &str = "72cd6e8422c407fb6d098690f1130b7d";
    const OTHER_FP: &str = "22222222222222222222222222222222";
    const MEMBER: &str = "fed-computer:72cd6e8422c407fb6d098690f1130b7d";
    const PAIRING: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:1";

    fn paired(devices: Value) -> VaultSharingSnapshot {
        decode_snapshot(&json!({
            "self": {"static_public_key_hex": "00".repeat(32)},
            "devices": devices
        }))
        .unwrap()
    }

    fn current_pairing() -> VaultSharingSnapshot {
        paired(json!([
            {"fingerprint": OTHER_FP, "pairing_id": "other:2", "class": "computer", "shares": []},
            {"fingerprint": FP, "pairing_id": PAIRING, "class": "computer", "shares": []}
        ]))
    }

    fn fixture_reply() -> Value {
        let file: Value = serde_json::from_str(include_str!(
            "../../../credentials-module/tests/fixtures/callosum/peer-keys-v4/cases.json"
        ))
        .unwrap();
        file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "vault_sees_bus_and_fleet_keys")
            .unwrap()["reply"]
            .clone()
    }

    #[test]
    fn joins_by_fingerprint_and_exposes_only_current_box_and_announced_keys() {
        let mut peers = fixture_reply();
        let keys = &mut peers["peers"][0]["key_record"]["keys"];
        keys["vault_transfer_x25519"]["pub"] = json!("22".repeat(32));
        keys["fleet_record_ed25519"]["pub"] = json!("33".repeat(32));
        let paired = current_pairing();
        let join = HubBindings::join(OWN_BOX, &paired, &peers).unwrap();
        let binding = join.by_box(BOX).unwrap();
        assert_eq!(join.bindings().count(), 1);
        assert_eq!(join.member(MEMBER), HubMember::Bound(binding));
        assert_eq!(binding.member_id, MEMBER);
        assert_eq!(binding.box_id, BOX);
        assert_eq!(binding.pairing_id, PAIRING);
        assert_eq!(binding.vault_transfer_x25519, Some([0x22; 32]));
        assert_eq!(binding.fleet_record_ed25519, Some([0x33; 32]));

        peers["peers"][0]["machine_id"] = json!(NEW_BOX);
        let join = HubBindings::join(OWN_BOX, &paired, &peers).unwrap();
        assert!(join.by_box(BOX).is_none());
        assert_eq!(join.by_box(NEW_BOX).unwrap().member_id, MEMBER);
    }

    #[test]
    fn disagreement_is_unmapped_not_unpaired() {
        let paired = current_pairing();
        let unpaired = self::paired(json!([]));
        let mut peer_keys = fixture_reply();
        let empty = json!({"peers": []});
        for (snapshot, peers) in [(&paired, &empty), (&unpaired, &peer_keys)] {
            let join = HubBindings::join(OWN_BOX, snapshot, peers).unwrap();
            assert_eq!(join.member(MEMBER), HubMember::Unmapped);
            assert!(join.by_box(BOX).is_none());
        }
        peer_keys["peers"][0]["pairing_id"] = json!("new-pairing:2");
        let join = HubBindings::join(OWN_BOX, &paired, &peer_keys).unwrap();
        assert_eq!(join.member(MEMBER), HubMember::Unmapped);
        assert!(join.by_box(BOX).is_none());
        assert_eq!(
            HubBindings::join(OWN_BOX, &unpaired, &empty)
                .unwrap()
                .member(MEMBER),
            HubMember::Absent
        );
        assert!(HubBindings::join(OWN_BOX, &unpaired, &json!({"code": "fed_not_ready"})).is_none());
        assert!(HubBindings::join(OWN_BOX, &unpaired, &json!({"peers": [{}]})).is_none());
    }

    #[test]
    fn only_unique_valid_boxes_of_other_computers_map() {
        let paired = current_pairing();
        let regular = fixture_reply();
        for (field, value) in [
            ("class", json!("phone")),
            ("class", Value::Null),
            ("machine_id", Value::Null),
            ("machine_id", json!("not-a-box")),
            ("machine_id", json!(OWN_BOX)),
        ] {
            let mut keys = regular.clone();
            keys["peers"][0][field] = value;
            let join = HubBindings::join(OWN_BOX, &paired, &keys).unwrap();
            assert_eq!(join.member(MEMBER), HubMember::Unmapped);
            assert_eq!(join.bindings().count(), 0);
        }
        let mut duplicate = regular;
        duplicate["peers"].as_array_mut().unwrap().push(json!({
            "class": "phone", "fingerprint": OTHER_FP, "machine_id": BOX
        }));
        let join = HubBindings::join(OWN_BOX, &paired, &duplicate).unwrap();
        assert_eq!(join.member(MEMBER), HubMember::Unmapped);
        assert!(join.by_box(BOX).is_none());
    }

    #[test]
    fn machine_ids_lead_to_the_fingerprint_of_one_paired_computer() {
        let fingerprint = MEMBER.strip_prefix("fed-computer:").unwrap();
        let mut reply = fixture_reply();
        assert_eq!(
            computers_by_machine(&reply),
            [(BOX.to_owned(), fingerprint.to_owned())].into()
        );
        let mut phone = reply.clone();
        phone["peers"][0]["class"] = json!("phone");
        assert!(computers_by_machine(&phone).is_empty());
        reply["peers"].as_array_mut().unwrap().push(json!({
            "class": "computer", "fingerprint": OTHER_FP, "machine_id": BOX
        }));
        assert!(computers_by_machine(&reply).is_empty(), "a copied computer");
        assert!(computers_by_machine(&json!({"code": "fed_not_ready"})).is_empty());
    }

    #[test]
    fn peer_key_watch_uses_the_same_join_as_the_read() {
        let file: Value = serde_json::from_str(include_str!(
            "../../../credentials-module/tests/fixtures/callosum/peer-keys-watch-v2/cases.json"
        ))
        .unwrap();
        let paired = current_pairing();
        assert_eq!(file["cases"].as_array().unwrap().len(), 5);
        for case in file["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let notices = case["notices"].as_array().unwrap();
            match name {
                "vault_open" => {
                    assert_eq!(notices.len(), 1);
                    let join = HubBindings::join(OWN_BOX, &paired, &notices[0]).unwrap();
                    let binding = join.by_box(BOX).expect("vault notice has a current box");
                    assert_eq!(binding.member_id, MEMBER);
                    assert_eq!(binding.pairing_id, PAIRING);
                    assert_eq!(binding.vault_transfer_x25519, None, "short fixture key");
                    assert_eq!(binding.fleet_record_ed25519, None, "not announced");
                }
                "ordinary_open" | "visible_key_change" => {
                    assert_eq!(notices.len(), 1);
                    let join = HubBindings::join(OWN_BOX, &paired, &notices[0]).unwrap();
                    assert_eq!(join.member(MEMBER), HubMember::Unmapped, "{name}");
                }
                "invisible_key_change" => assert!(notices.is_empty()),
                "not_ready" => {
                    assert!(notices.is_empty());
                    assert!(HubBindings::join(OWN_BOX, &paired, &case["refusal"]).is_none());
                }
                _ => panic!("unknown watch case: {name}"),
            }
        }
    }
}
