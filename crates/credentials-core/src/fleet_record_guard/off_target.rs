//! Verified deliveries for another computer are inventory, never local authority.

use std::collections::{BTreeMap, BTreeSet};

use cingulate_grant::{Decision, Holder, Row, SubjectKind};
use cortexkit_fleet_records::{self as records, Cancel, Computers, Kind, Record, Refusal, Signer};

use super::{
    answer, applied,
    delivery::{decode_grant_payload, Delivery},
    effect::fleet_gate,
    secret_delivery::{is_secret, signed_sign_in},
    Evaluation, Step,
};
use crate::store::{
    fleet_records::{FleetRecordTransaction, RecordAnswer, RecordKey},
    sha256_hex_of_bytes,
};

#[derive(Clone, Copy)]
pub(super) enum OffTarget<'a> {
    Refuse,
    Verify { first_computer: &'a str },
}

pub(super) fn classify<'a>(incoming: &'a Delivery<'_>, machine: &str) -> Option<OffTarget<'a>> {
    let (issuer, scope) = match &incoming.record {
        Record::Grant(grant) => (&grant.issuer, &grant.computers),
        Record::Revoke(revoke) => (&revoke.issuer, &revoke.computers),
        _ => return None,
    };
    let Computers::Listed(computers) = scope else {
        return None;
    };
    if issuer != "claustrum" || computers.iter().any(|id| id == machine) {
        return None;
    }
    let first_computer = computers.first()?;
    if let Record::Grant(grant) = &incoming.record {
        // Decode only to select the branch. Neither this classification nor a matching
        // local record is proof that this container is authentic.
        let payload = decode_grant_payload(grant, computers, incoming.payload.as_deref()).ok()?;
        if !is_secret(&payload) {
            return None;
        }
        if computers.len() != 1
            || !matches!(incoming.signer, Some(Signer::Device { .. }))
            // The other computer decides whether its own switch covers a `keep_existing`
            // record. Here either decision only becomes a listed copy without authority.
            || !matches!(
                payload.decision(),
                Decision::Use | Decision::KeepExisting
            )
        {
            return Some(OffTarget::Refuse);
        }
    }
    Some(OffTarget::Verify { first_computer })
}

pub(super) fn deliver(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
    incoming: &Delivery<'_>,
    bytes: &[u8],
    route: OffTarget<'_>,
    keys_loaded: bool,
) -> rusqlite::Result<Step<RecordAnswer>> {
    if let OffTarget::Verify { first_computer } = route {
        let fleet = &incoming.header.fleet_id;
        if incoming.header.kind == Kind::Revoke
            && tx.has_retained_signed_return(&incoming.header, bytes)?
        {
            return Ok(Step::Done(applied(), None));
        }
        let current = fleet_gate(env.fleet, fleet).is_none();
        if !keys_loaded && current {
            return Ok(Step::NeedKeys);
        }
        let hash = sha256_hex_of_bytes(bytes);
        match settle(tx, env, incoming, bytes, &hash, first_computer)? {
            Settlement::Retained => return Ok(Step::Done(applied(), None)),
            Settlement::Settled => {}
            Settlement::Waiting => {
                let arrival = if env.waiting_bounds && !tx.has_off_target_container(fleet, &hash)? {
                    Some(env.now)
                } else {
                    None
                };
                env.wait_for_key(tx, incoming, &hash, bytes.len(), arrival)?;
                tx.hold_off_target_container(fleet, &hash, bytes)?;
                if current && tx.is_unresolved_held_return(&incoming.header, incoming.raw)? {
                    return Ok(Step::Done(answer("record_unsettled"), None));
                }
            }
        }
    }
    Ok(Step::Done(answer("wrong_computer"), None))
}

pub(super) fn recheck(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
) -> rusqlite::Result<()> {
    if env.fleet.is_empty() || env.keys.is_none() {
        return Ok(());
    }
    for container in tx.off_target_containers(env.fleet)? {
        let incoming =
            Delivery::decode(&container.bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if let Some(OffTarget::Verify { first_computer }) = classify(&incoming, env.machine) {
            let settlement = settle(
                tx,
                env,
                &incoming,
                &container.bytes,
                &container.hash,
                first_computer,
            )?;
            if matches!(settlement, Settlement::Waiting) {
                if env.should_expire(tx, &incoming, &container.hash)? {
                    tx.drop_off_target_container(env.fleet, &container.hash)?;
                } else {
                    env.wait_for_key(tx, &incoming, &container.hash, container.bytes.len(), None)?;
                }
            }
        } else {
            tx.drop_off_target_container(env.fleet, &container.hash)?;
        }
    }
    Ok(())
}

enum Settlement {
    Waiting,
    Settled,
    Retained,
}

fn settle(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
    incoming: &Delivery<'_>,
    bytes: &[u8],
    hash: &str,
    first_computer: &str,
) -> rusqlite::Result<Settlement> {
    let header = &incoming.header;
    let Some(keys) = env
        .keys
        .filter(|_| fleet_gate(env.fleet, &header.fleet_id).is_none())
    else {
        return Ok(Settlement::Waiting);
    };
    let result = env.verify_container(
        tx,
        incoming,
        bytes,
        records::Context {
            expected_kinds: &[Kind::Grant, Kind::Revoke],
            fleet_id: env.fleet,
            machine_id: first_computer,
            now_ms: env.now,
            keys,
            // Late copies still verify; the delivery window limits authority on the target.
            first_apply: header.deliver_until_ms.is_some_and(|end| env.now <= end),
        },
    )?;
    let mut settlement = Settlement::Settled;
    match result {
        Ok(verified) => match (verified.record, verified.payload) {
            (Record::Grant(grant), Some(payload)) => {
                let Computers::Listed(computers) = &grant.computers else {
                    return Err(rusqlite::Error::InvalidQuery);
                };
                let verified = decode_grant_payload(&grant, computers, Some(&payload))
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                tx.remember_verified_grant(&grant.id, &grant.fleet_id, &verified)?;
                tx.keep_inert_copy(header, first_computer, incoming.raw, &payload)?;
            }
            (Record::Revoke(_), None) => {
                if tx.retain_verified_signed_return(header, incoming.raw, hash, bytes)? {
                    settlement = Settlement::Retained;
                }
                tx.keep_off_target_revoke(header, incoming.raw, env.now)?;
            }
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        Err(Refusal::SignerUnknown) => return Ok(Settlement::Waiting),
        // Signer removal, bad signatures and all other terminal refusals discard only
        // this container. A different container for the same record can still verify.
        Err(_) => {}
    }
    tx.drop_off_target_container(env.fleet, hash)?;
    Ok(settlement)
}

/// A Secrets-page inventory entry, not an accepted grant or a source of permissions.
#[derive(Debug, Eq, PartialEq)]
pub struct InertSecretCopy {
    pub fleet_id: String,
    pub target_computer_id: String,
    pub key: RecordKey,
    /// The signed end time of the grant, when it has one.
    pub expires_at_ms: Option<i64>,
    /// True when no row remains unremoved. A row counts as removed once this vault started
    /// its removal or holds a verified revoke of it, which does not say that the target
    /// computer has applied it.
    pub removed: bool,
    pub rows: Vec<InertSecretCopyRow>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct InertSecretCopyRow {
    pub row_key: String,
    pub subject_kind: SubjectKind,
    pub subject_id: String,
    pub(crate) destination: Option<cingulate_grant::SecretDestination>,
    /// The holder exactly as the signed payload names it.
    pub holder: Holder,
    /// The HTTP methods an API key's flow grant allows, as signed.
    pub methods: Option<Vec<String>>,
    /// Whether the signed row also covers pressing the website's sign-in button.
    pub sign_in: bool,
    pub removed: bool,
    pub(super) history_row: Option<serde_json::Value>,
}

/// What one cancel takes from a grant: one row or, without a key, every row, and one action
/// or, without an id, every action.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Selector {
    row_key: Option<String>,
    action_id: Option<String>,
}

impl Selector {
    /// A secret's row has one action, so a cancel of that action takes the whole row.
    fn covers<'a>(&self, row_key: &str, mut actions: impl Iterator<Item = &'a str>) -> bool {
        self.row_key.as_deref().is_none_or(|key| key == row_key)
            && self
                .action_id
                .as_deref()
                .is_none_or(|id| actions.any(|action| action == id))
    }
}

/// Selectors by grant id.
type ByGrant = BTreeMap<String, BTreeSet<Selector>>;

#[derive(Default)]
struct Revocations {
    by_target: BTreeMap<String, ByGrant>,
    /// Verified revokes addressed to the whole fleet, which reach every target.
    fleet_wide: ByGrant,
}

impl Revocations {
    fn removed(&self, target: &str, grant_id: &str, row: &Row) -> bool {
        self.selectors(target, grant_id).any(|selector| {
            selector.covers(
                row.row_key(),
                row.actions().iter().map(|action| action.id.as_str()),
            )
        })
    }

    fn selectors(&self, target: &str, grant_id: &str) -> impl Iterator<Item = &Selector> {
        [
            self.by_target.get(target).and_then(|g| g.get(grant_id)),
            self.fleet_wide.get(grant_id),
        ]
        .into_iter()
        .flatten()
        .flatten()
    }
}

/// Only checked records can suppress a shown member. Pending local removal intents do not
/// belong here, and a checked cancel can arrive before this vault has a copy of the grant.
pub(crate) struct CheckedShownCancels(Revocations);

impl CheckedShownCancels {
    pub(crate) fn read(tx: &FleetRecordTransaction<'_, '_>, fleet: &str) -> rusqlite::Result<Self> {
        let mut revocations = Revocations::default();
        let mut add = |computers, cancels| match computers {
            Computers::Fleet => select(&mut revocations.fleet_wide, cancels),
            Computers::Listed(targets) => {
                if let [target] = targets.as_slice() {
                    select(
                        revocations.by_target.entry(target.clone()).or_default(),
                        cancels,
                    );
                }
            }
        };
        for bytes in tx.off_target_revokes(fleet)? {
            let Ok(Record::Revoke(revoke)) = Record::decode(&bytes) else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            add(revoke.computers, revoke.cancels);
        }
        for removal in tx.removals(fleet)? {
            add(removal.computers, removal.cancels);
        }
        Ok(Self(revocations))
    }

    pub(crate) fn covers(&self, target: &str, grant_id: &str, row: &str, action: &str) -> bool {
        self.0
            .selectors(target, grant_id)
            .any(|selector| selector.covers(row, std::iter::once(action)))
    }
}

fn select(grants: &mut ByGrant, cancels: Vec<Cancel>) {
    for cancel in cancels {
        if let Cancel::Grant {
            grant_id,
            row_key,
            action_id,
        } = cancel
        {
            grants
                .entry(grant_id)
                .or_default()
                .insert(Selector { row_key, action_id });
        }
    }
}

fn revocations(tx: &FleetRecordTransaction<'_, '_>, fleet: &str) -> rusqlite::Result<Revocations> {
    let mut found = Revocations::default();
    // A removal this vault started narrows its copy at once, before the signed revoke
    // returns. It always names one grant of its target, as a whole or one row of it.
    for (target, grant_id, row_key) in tx.off_target_removal_intents(fleet)? {
        let cancel = Cancel::Grant {
            grant_id,
            row_key,
            action_id: None,
        };
        select(found.by_target.entry(target).or_default(), vec![cancel]);
    }
    for record in tx.off_target_revokes(fleet)? {
        let Ok(Record::Revoke(revoke)) = Record::decode(&record) else {
            return Err(rusqlite::Error::InvalidQuery);
        };
        let Computers::Listed(targets) = revoke.computers else {
            continue;
        };
        let [target] = targets.as_slice() else {
            continue;
        };
        select(
            found.by_target.entry(target.clone()).or_default(),
            revoke.cancels,
        );
    }
    for removal in tx.removals(fleet)? {
        if removal.computers == Computers::Fleet {
            select(&mut found.fleet_wide, removal.cancels);
        }
    }
    Ok(found)
}

pub(crate) fn list_inert_secret_copies(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
) -> rusqlite::Result<Vec<InertSecretCopy>> {
    list_inert_secret_copies_with_history(tx, fleet, false)
}

pub(super) fn list_inert_secret_copies_with_history(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    history: bool,
) -> rusqlite::Result<Vec<InertSecretCopy>> {
    let copies = tx.inert_copies(fleet)?;
    if copies.is_empty() {
        return Ok(Vec::new());
    }
    // Both sides are read in one snapshot. A revoke kept before its copy arrived
    // already affects the copy the first time a reader can see it.
    let revocations = revocations(tx, fleet)?;
    copies
        .into_iter()
        .map(|copy| {
            let Ok(Record::Grant(grant)) = Record::decode(&copy.record) else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            let payload = decode_grant_payload(
                &grant,
                std::slice::from_ref(&copy.target_computer_id),
                Some(&copy.payload),
            )
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let rows: Vec<_> = payload
                .rows()
                .iter()
                .map(|row| InertSecretCopyRow {
                    removed: revocations.removed(&copy.target_computer_id, &copy.key.id, row),
                    row_key: row.row_key().to_owned(),
                    subject_kind: row.subject().kind,
                    subject_id: row.subject().id.clone(),
                    destination: row.subject().destination.clone(),
                    holder: row.holder().clone(),
                    methods: row.methods().map(<[String]>::to_vec),
                    sign_in: signed_sign_in(row),
                    history_row: if history {
                        super::secret_permission_rows::remote_removal_row(
                            &copy.key.id,
                            row,
                            grant.issued_at_ms,
                            payload.expires_at_ms(),
                        )
                    } else {
                        None
                    },
                })
                .collect();
            Ok(InertSecretCopy {
                fleet_id: fleet.into(),
                target_computer_id: copy.target_computer_id,
                key: copy.key,
                expires_at_ms: payload.expires_at_ms(),
                removed: rows.iter().all(|row| row.removed),
                rows,
            })
        })
        .collect()
}
