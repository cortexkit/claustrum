//! Fleet records for what a person ticked in a list.
//!
//! A person ticks, for example, which agents may use a service. The offer says
//! which holder stands behind each option and what the holder would be allowed.
//! From the offer and the ticked options, everybody who needs the records builds
//! the same bytes: the program that shows them for signing, and the one that puts
//! the signature on them.

use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::{Computers, Grant, Record, MAX_DIGESTS};
use serde_json::Value;

use crate::{
    decode::{access, lower_hex, plain_holder, Node, Object},
    derive_row_key, Decision, GrantInput, GrantPayload, Holder, Refusal, Row, RowInput, Subject,
    SubjectKind, MAX_SAFE_INTEGER,
};

const MAX_ACCESS: usize = 16;
const MAX_ROWS: usize = 64;
const MAX_REPLACED: usize = 16;

/// The canonical bytes of an unsigned `fleet-grant/v1` record and of its payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PickedRecord {
    pub grant_id: String,
    pub record: Vec<u8>,
    pub payload: Vec<u8>,
}

/// A checked offer. Every choice of its options gives valid records.
#[derive(Clone, Debug)]
pub struct PickedGrant {
    issuer: String,
    fleet_id: String,
    computers: Vec<String>,
    issued_at_ms: i64,
    deliver_until_ms: i64,
    expires_at_ms: Option<i64>,
    access: Vec<RowInput>,
    records: Vec<Offered>,
}

#[derive(Clone, Debug)]
struct Offered {
    grant_id: String,
    holders: BTreeMap<String, OfferedHolder>,
}

#[derive(Clone, Debug)]
struct OfferedHolder {
    holder: Holder,
    replaces: BTreeSet<String>,
}

/// The records for the ticked options of an offer, in the order of its `records`.
///
/// `grant` is the offer:
///
/// ```json
/// {"issuer":"…","fleet_id":"…","computers":["…"],
///  "issued_at_ms":0,"deliver_until_ms":0,"expires_at_ms":null,
///  "access":[{"subject":{"kind":"package","id":"…"},"actions":[…]}],
///  "records":[{"grant_id":"…","holders":{
///    "cedar":{"holder":{"kind":"agent","agent_id":"…"},"replaces":["…"]}}}]}
/// ```
///
/// A record holds one row for each of its ticked holders and each entry of
/// `access`. A record without a ticked option is left out, and a ticked option
/// that stands in no record is ignored. The order and repetitions of `ticked`
/// make no difference. `subject_names` may stand in the offer. It is only for
/// display, so nothing here depends on it.
///
/// The whole offer is checked, also the parts that nobody ticked.
pub fn picked<T: AsRef<str>>(grant: &Value, ticked: &[T]) -> Result<Vec<PickedRecord>, Refusal> {
    PickedGrant::decode(grant)?.records(ticked)
}

/// Whether a row's holder and subject may stand on a card that is not made for
/// permissions alone. Secrets, saved keys, bots and automations may not. The
/// refusal names the member of the row.
pub fn allowed_on_ordinary_cards(row: &Row) -> Result<(), Refusal> {
    check_holder(row.holder(), "holder")?;
    check_subject(row.subject(), "subject")
}

fn check_holder(holder: &Holder, path: &str) -> Result<(), Refusal> {
    match holder {
        Holder::Agent { .. } | Holder::Project { .. } | Holder::Computer => Ok(()),
        Holder::Package { .. } | Holder::Flow { .. } => {
            Err(Refusal::invalid(format!("{path}.kind")))
        }
    }
}

fn check_subject(subject: &Subject, path: &str) -> Result<(), Refusal> {
    match subject.kind {
        SubjectKind::Package | SubjectKind::Connection | SubjectKind::Ability => Ok(()),
        SubjectKind::Bot | SubjectKind::Credential | SubjectKind::Secret => {
            Err(Refusal::invalid(format!("{path}.kind")))
        }
    }
}

fn millis(node: &Node<'_>) -> Result<i64, Refusal> {
    node.value
        .as_i64()
        .filter(|ms| (0..=MAX_SAFE_INTEGER).contains(ms))
        .ok_or_else(|| node.invalid())
}

fn id(node: &Node<'_>) -> Result<String, Refusal> {
    node.checked_string(|id| lower_hex(id, 32))
        .map(str::to_owned)
}

impl PickedGrant {
    pub fn decode(grant: &Value) -> Result<Self, Refusal> {
        let root = Node {
            value: grant,
            path: String::new(),
        }
        .object()?;
        root.closed(&[
            "issuer",
            "fleet_id",
            "computers",
            "issued_at_ms",
            "deliver_until_ms",
            "expires_at_ms",
            "access",
            "records",
            "subject_names",
        ])?;
        let offer = Self {
            issuer: root.member("issuer")?.string()?.into(),
            fleet_id: root.member("fleet_id")?.string()?.into(),
            computers: root.member("computers")?.list(1, 64, |node| id(&node))?,
            issued_at_ms: millis(&root.member("issued_at_ms")?)?,
            deliver_until_ms: millis(&root.member("deliver_until_ms")?)?,
            expires_at_ms: {
                let node = root.member("expires_at_ms")?;
                if node.value.is_null() {
                    None
                } else {
                    Some(millis(&node)?)
                }
            },
            access: Self::access(&root)?,
            records: Self::offered(&root)?,
        };
        if offer.deliver_until_ms < offer.issued_at_ms {
            return Err(Refusal::invalid("deliver_until_ms"));
        }
        // The largest record of each entry, so that no choice can fail later.
        for (index, entry) in offer.records.iter().enumerate() {
            let all: BTreeSet<_> = entry.holders.keys().map(String::as_str).collect();
            let limit = || Refusal::new("limit_exceeded", format!("records[{index}].holders"));
            if all.len() * offer.access.len() > MAX_ROWS
                || entry.replaced(&all).len() > MAX_REPLACED
            {
                return Err(limit());
            }
            offer.build(entry, &all).map_err(|refusal| {
                if refusal.code == "payload_too_large" {
                    limit()
                } else {
                    refusal
                }
            })?;
        }
        Ok(offer)
    }

    fn access(root: &Object<'_>) -> Result<Vec<RowInput>, Refusal> {
        let rows = root.member("access")?.list(1, MAX_ACCESS, |node| {
            let path = node.path.clone();
            let row = access(node)?;
            check_subject(&row.subject, &format!("{path}.subject"))?;
            Ok(row)
        })?;
        let mut seen = BTreeSet::new();
        for (index, row) in rows.iter().enumerate() {
            if !seen.insert(derive_row_key(row)) {
                return Err(Refusal::new("repeated", format!("access[{index}]")));
            }
        }
        Ok(rows)
    }

    fn offered(root: &Object<'_>) -> Result<Vec<Offered>, Refusal> {
        let records = root.member("records")?.list(1, MAX_DIGESTS, |node| {
            let entry = node.object()?;
            entry.closed(&["grant_id", "holders"])?;
            let grant_id = id(&entry.member("grant_id")?)?;
            let node = entry.member("holders")?;
            let invalid = node.invalid();
            let options = node.object()?;
            if options.map.is_empty() {
                return Err(invalid);
            }
            let mut holders = BTreeMap::<String, OfferedHolder>::new();
            for option in options.map.keys() {
                let object = options.member(option)?.object()?;
                object.closed(&["holder", "replaces"])?;
                let node = object.member("holder")?;
                let path = node.path.clone();
                let holder = plain_holder(node)?;
                check_holder(&holder, &path)?;
                if holders.values().any(|earlier| earlier.holder == holder) {
                    return Err(Refusal::new("repeated", path));
                }
                let replaces = object
                    .optional("replaces")
                    .map(|node| node.list(0, MAX_REPLACED, |node| id(&node)))
                    .transpose()?
                    .unwrap_or_default();
                holders.insert(
                    option.clone(),
                    OfferedHolder {
                        holder,
                        replaces: replaces.into_iter().collect(),
                    },
                );
            }
            Ok(Offered { grant_id, holders })
        })?;
        let mut grant_ids = BTreeSet::new();
        let mut options = BTreeSet::new();
        for (index, entry) in records.iter().enumerate() {
            let repeated = |member: &str| {
                Err(Refusal::new(
                    "repeated",
                    format!("records[{index}].{member}"),
                ))
            };
            if !grant_ids.insert(&entry.grant_id) {
                return repeated("grant_id");
            }
            if let Some(option) = entry.holders.keys().find(|id| !options.insert(*id)) {
                return repeated(&format!("holders.{option}"));
            }
        }
        Ok(records)
    }

    /// The options of each entry of `records`, in the order of the entries.
    pub fn options(&self) -> impl Iterator<Item = impl Iterator<Item = &str>> {
        self.records
            .iter()
            .map(|entry| entry.holders.keys().map(String::as_str))
    }

    /// See [`picked`].
    pub fn records<T: AsRef<str>>(&self, ticked: &[T]) -> Result<Vec<PickedRecord>, Refusal> {
        let ticked: BTreeSet<_> = ticked.iter().map(AsRef::as_ref).collect();
        self.records
            .iter()
            .filter(|entry| {
                entry
                    .holders
                    .keys()
                    .any(|option| ticked.contains(option.as_str()))
            })
            .map(|entry| self.build(entry, &ticked))
            .collect()
    }

    fn build(&self, entry: &Offered, ticked: &BTreeSet<&str>) -> Result<PickedRecord, Refusal> {
        let rows = entry
            .ticked(ticked)
            .flat_map(|offered| {
                self.access.iter().map(|access| RowInput {
                    holder: offered.holder.clone(),
                    ..access.clone()
                })
            })
            .collect();
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: entry.grant_id.clone(),
                issuer: self.issuer.clone(),
                decision: Decision::Use,
                rows,
                computers: self.computers.clone(),
                expires_at_ms: self.expires_at_ms,
                replaces: entry.replaced(ticked).into_iter().collect(),
            },
            self.issued_at_ms,
        )?;
        let in_range = |ms: i64| u64::try_from(ms).expect("checked to be a positive time");
        let record = Record::Grant(Grant {
            id: entry.grant_id.clone(),
            fleet_id: self.fleet_id.clone(),
            issuer: self.issuer.clone(),
            computers: Computers::Listed(payload.computers().to_vec()),
            payload_digest: payload.payload_digest(),
            issued_at_ms: in_range(self.issued_at_ms),
            deliver_until_ms: in_range(self.deliver_until_ms),
        })
        .canonical_bytes()
        .map_err(|refusal| Refusal::new(refusal.code(), "$"))?;
        Ok(PickedRecord {
            grant_id: entry.grant_id.clone(),
            record,
            payload: payload.canonical_bytes().to_vec(),
        })
    }
}

impl Offered {
    fn ticked<'a>(&'a self, ticked: &'a BTreeSet<&str>) -> impl Iterator<Item = &'a OfferedHolder> {
        self.holders
            .iter()
            .filter(|(option, _)| ticked.contains(option.as_str()))
            .map(|(_, offered)| offered)
    }

    fn replaced(&self, ticked: &BTreeSet<&str>) -> BTreeSet<String> {
        self.ticked(ticked)
            .flat_map(|offered| offered.replaces.iter().cloned())
            .collect()
    }
}
