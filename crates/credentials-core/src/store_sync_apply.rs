//! Authenticate at the transport boundary; validate and apply the entire plaintext here.

use super::{identity, live, reread, *};
use crate::federation::is_lower_hex_16_bytes;
use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

/// Identity from the current, listed binding and generation from the verified
/// envelope. The caller must check the binding, keys and envelope before calling
/// the store, and serialize changes to the binding with delivery.
pub struct SyncReadContext<'a> {
    pub fingerprint: &'a str,
    pub stream_key: &'a str,
    pub writer_box: &'a str,
    pub own_box: &'a str,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncApplyOutcome {
    Applied,
    Replay,
    Ended,
    HandOverPending,
    Rejected(SyncRejection),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncRejection {
    InvalidList,
    HistoryRegressed,
}

impl SyncRejection {
    fn reason(self) -> &'static str {
        match self {
            Self::InvalidList => "list_rejected",
            Self::HistoryRegressed => "history_regressed",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub(in crate::store) enum Domain {
    Credential,
    Secret,
}

impl Domain {
    pub(super) fn from_db(domain: &str) -> rusqlite::Result<Self> {
        match domain {
            "credential" => Ok(Self::Credential),
            "secret" => Ok(Self::Secret),
            _ => Err(rusqlite_err("unknown sync domain")),
        }
    }

    pub(super) fn name(self, id: &str) -> SyncName<'_> {
        match self {
            Self::Credential => SyncName::Credential(id),
            Self::Secret => SyncName::Secret(id),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::store) struct ItemName {
    pub(in crate::store) domain: Domain,
    pub(in crate::store) id: String,
}

impl ItemName {
    /// The name under which a row takes part in sync. It differs from the row's own name
    /// only for a secret for a local program: see [`local_programs::synced_id`].
    pub(in crate::store) fn of(conn: &Connection, name: SyncName<'_>) -> rusqlite::Result<Self> {
        Ok(match name {
            SyncName::Credential(id) => Self {
                domain: Domain::Credential,
                id: id.to_owned(),
            },
            SyncName::Secret(name) => Self {
                domain: Domain::Secret,
                id: local_programs::synced_id(conn, name)?,
            },
        })
    }

    pub(in crate::store) fn as_name(&self) -> SyncName<'_> {
        self.domain.name(&self.id)
    }
}

#[cfg(test)]
thread_local! {
    /// Makes this build know one more member of items and notes, as a newer one does.
    pub(super) static NEWER_MEMBER: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Whether `raw` is an object with no member besides `members`.
fn has_only(raw: &RawValue, members: &[&str]) -> bool {
    let known = |key: &str| {
        #[cfg(test)]
        if NEWER_MEMBER.get() == Some(key) {
            return true;
        }
        members.contains(&key)
    };
    serde_json::from_str::<BTreeMap<String, serde::de::IgnoredAny>>(raw.get())
        .is_ok_and(|fields| fields.keys().all(|key| known(key)))
}

fn parse_value(raw: &RawValue) -> serde_json::Result<serde_json::Value> {
    serde_json::from_str(raw.get())
}

/// One synced value with its address. The id, owner, version, time and source must be
/// valid for a list to be accepted. The name and the value need not be known to this
/// build: a newer one may have written them.
#[derive(Clone)]
pub(super) struct Item {
    pub(super) item_id: String,
    pub(super) owner: String,
    pub(super) version: u64,
    pub(super) created_at_ms: i64,
    pub(super) from: Option<ItemSource>,
    /// `None` if this build doesn't know what the item names.
    pub(super) name: Option<ItemName>,
    pub(super) value: serde_json::Value,
    /// A received item as it came, member for member. It is kept in this form, so that a
    /// later build finds what this one doesn't know.
    raw: Option<Box<RawValue>>,
    /// Whether the item has only members that this build knows, apart from its value.
    whole: bool,
}

impl Item {
    /// An item that this vault publishes itself.
    pub(super) fn own(
        item_id: String,
        owner: String,
        name: ItemName,
        (version, created_at_ms): (u64, i64),
        from: Option<ItemSource>,
        value: serde_json::Value,
    ) -> Self {
        Self {
            item_id,
            owner,
            version,
            created_at_ms,
            from,
            name: Some(name),
            value,
            raw: None,
            whole: true,
        }
    }

    fn parse(raw: Box<RawValue>) -> Option<Self> {
        #[derive(Deserialize)]
        struct Frame<'a> {
            item_id: String,
            owner: String,
            version: u64,
            created_at_ms: i64,
            #[serde(borrow, default)]
            from: Option<&'a RawValue>,
            #[serde(borrow, default)]
            name: Option<&'a RawValue>,
            #[serde(borrow, default)]
            value: Option<&'a RawValue>,
        }
        let frame: Frame<'_> = serde_json::from_str(raw.get()).ok()?;
        let from = match frame.from {
            Some(from) => Some(serde_json::from_str::<ItemSource>(from.get()).ok()?),
            None => None,
        };
        let name = frame
            .name
            .and_then(|name| serde_json::from_str::<ItemName>(name.get()).ok());
        let value = frame.value.and_then(|value| parse_value(value).ok());
        let whole = name.is_some()
            && value.is_some()
            && frame
                .name
                .is_some_and(|name| has_only(name, &["domain", "id"]))
            && frame
                .from
                .is_none_or(|from| has_only(from, &["owner", "item_id", "version"]))
            && has_only(
                &raw,
                &[
                    "item_id",
                    "owner",
                    "name",
                    "version",
                    "created_at_ms",
                    "from",
                    "value",
                ],
            );
        Some(Self {
            item_id: frame.item_id,
            owner: frame.owner,
            version: frame.version,
            created_at_ms: frame.created_at_ms,
            from,
            name,
            value: value.unwrap_or_default(),
            raw: Some(raw),
            whole,
        })
    }

    /// The name, if this vault could publish the item's value under an item of its own. It
    /// can't if it doesn't know what the item names, or if there are members beside the
    /// value whose meaning, possibly for this very item, it doesn't know.
    pub(super) fn passable_name(&self) -> Option<&ItemName> {
        self.name.as_ref().filter(|_| self.whole)
    }

    pub(super) fn is_named(&self, domain: Domain, id: &str) -> bool {
        self.name
            .as_ref()
            .is_some_and(|name| name.domain == domain && name.id == id)
    }

    /// The value, or [`live::SyncValue::Waiting`] if this build can't read all of the item.
    pub(super) fn decode(&self) -> live::SyncValue {
        match (self.passable_name(), &self.raw) {
            (Some(name), _) => live::decode_value(name, &self.value),
            // JSON that only this parser can't represent, such as a huge number, is
            // still compared by its text.
            (None, Some(raw)) => {
                live::SyncValue::Waiting(parse_value(raw).unwrap_or_else(|_| raw.get().into()))
            }
            (None, None) => live::SyncValue::Waiting(self.value.clone()),
        }
    }

    fn same_text(&self, other: &Self) -> bool {
        matches!((&self.raw, &other.raw), (Some(a), Some(b)) if a.get() == b.get())
    }

    /// Whether this item can't follow `old`, which has the same id and `last` as its latest
    /// known version. An item keeps its name, creation time and kind, and one version has
    /// one content. A content that this build can't read is compared as it came.
    fn contradicts(&self, old: &Self, last: u64) -> bool {
        if self.same_text(old) {
            return false;
        }
        if self.name != old.name || self.created_at_ms != old.created_at_ms {
            return true;
        }
        if self.version == last {
            return self.from != old.from || !old.decode().same_version_value(&self.decode());
        }
        self.version > last
            && live::kind_changed(&old.value, &self.value)
            && !old.decode().is_waiting()
            && !self.decode().is_waiting()
    }
}

impl Serialize for Item {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Members<'a> {
            item_id: &'a str,
            owner: &'a str,
            name: &'a Option<ItemName>,
            version: u64,
            created_at_ms: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            from: &'a Option<ItemSource>,
            value: &'a serde_json::Value,
        }
        match &self.raw {
            Some(raw) => raw.serialize(serializer),
            None => Members {
                item_id: &self.item_id,
                owner: &self.owner,
                name: &self.name,
                version: self.version,
                created_at_ms: self.created_at_ms,
                from: &self.from,
                value: &self.value,
            }
            .serialize(serializer),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
pub(super) struct ItemSource {
    pub(super) owner: String,
    pub(super) item_id: String,
    pub(super) version: u64,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(super) struct Note {
    pub(super) owner: String,
    pub(super) item_id: String,
    pub(super) version: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) handover: bool,
}

/// A note with a member that this build doesn't know. A note deletes, so this one is not
/// carried out and not acknowledged. It is kept until a build that reads it does both.
pub(super) struct WaitingNote {
    frame: Note,
    raw: Box<RawValue>,
}

impl WaitingNote {
    /// Its entry among the waiting ids. An item id never contains `@`.
    pub(super) fn waiting_id(&self) -> String {
        format!("{}@{}", self.frame.item_id, self.frame.version)
    }
}

impl Serialize for WaitingNote {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.raw.serialize(serializer)
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct ItemVersion {
    pub(super) item_id: String,
    pub(super) version: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct Regression {
    item_id: String,
    version: u64,
    kind: RegressionKind,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum RegressionKind {
    Held,
    Deleted,
}

/// Feedback about one recipient, ready to serialize as `for_you`. It never
/// carries a value. A peer can still hold an item id that the recipient created
/// after its backup and no longer knows about after restoring that backup. A reader
/// ignores members it doesn't know, here and in the entries.
#[derive(Deserialize, Serialize)]
pub struct SyncFeedback {
    pub(super) floor: String,
    held: Vec<ItemVersion>,
    pub(super) deleted: Vec<ItemVersion>,
    notes_done: Vec<Note>,
    regressed: Vec<Regression>,
}

impl SyncFeedback {
    /// Whether the peer still has the item, at any version.
    pub(super) fn shows(&self, id: &str) -> bool {
        self.held.iter().any(|entry| entry.item_id == id)
    }

    pub(super) fn holds(&self, id: &str, version: u64) -> bool {
        self.held
            .iter()
            .any(|entry| entry.item_id == id && entry.version == version)
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Plaintext {
    List(Box<List>),
    Ended {},
}

#[derive(Serialize)]
pub(super) struct List {
    pub(super) generation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) abandon_id: Option<String>,
    pub(super) items: Vec<Item>,
    pub(super) notes: Vec<Note>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) continued: Vec<super::replacement::Continued>,
    pub(super) for_you: SyncFeedback,
    /// Received notes that wait for a later build. Never written to another vault.
    #[serde(skip)]
    pub(super) waiting_notes: Vec<WaitingNote>,
    /// Items of this writer that it no longer publishes because its vault started over or
    /// left, and that this vault can't pass on: see [`Item::passable_name`]. They are kept
    /// until a build that can takes them over. Never written to another vault.
    #[serde(skip)]
    pub(super) set_aside: Vec<Item>,
}

impl List {
    pub(super) fn notes_versions(&self) -> impl Iterator<Item = (&str, u64)> {
        self.notes
            .iter()
            .map(|note| (note.item_id.as_str(), note.version))
    }

    /// Whether the writer edited or deleted this item, rather than taking it over.
    pub(super) fn replaces(&self, item_id: &str) -> bool {
        self.notes
            .iter()
            .any(|note| !note.handover && note.item_id == item_id)
    }

    /// Every received value kept here, published by the writer or set aside.
    pub(super) fn kept_items(&self) -> impl Iterator<Item = &Item> {
        self.items.iter().chain(&self.set_aside)
    }

    /// Read a list and ignore the members this build doesn't know. A wrong frame, meaning
    /// anything but the content of an item, is `None`.
    fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Wire {
            generation: String,
            abandon_id: Option<String>,
            items: Vec<Box<RawValue>>,
            notes: Vec<Box<RawValue>>,
            #[serde(default)]
            continued: Vec<super::replacement::Continued>,
            for_you: SyncFeedback,
        }
        let wire: Wire = serde_json::from_slice(bytes).ok()?;
        let mut list = Self {
            generation: wire.generation,
            abandon_id: wire.abandon_id,
            items: parse_items(wire.items)?,
            notes: Vec::new(),
            continued: wire.continued,
            for_you: wire.for_you,
            waiting_notes: Vec::new(),
            set_aside: Vec::new(),
        };
        list.add_notes(wire.notes)?;
        super::replacement::well_formed(&list).then_some(list)
    }

    fn add_notes(&mut self, notes: Vec<Box<RawValue>>) -> Option<()> {
        for raw in notes {
            let note: Note = serde_json::from_str(raw.get()).ok()?;
            if has_only(&raw, &["owner", "item_id", "version", "handover"]) {
                self.notes.push(note);
            } else {
                self.waiting_notes.push(WaitingNote { frame: note, raw });
            }
        }
        Some(())
    }

    fn decode_retained(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Kept {
            #[serde(default)]
            waiting_notes: Vec<Box<RawValue>>,
            #[serde(default)]
            set_aside: Vec<Box<RawValue>>,
        }
        let Some(Plaintext::List(mut list)) = Plaintext::decode(bytes) else {
            return None;
        };
        let kept: Kept = serde_json::from_slice(bytes).ok()?;
        list.add_notes(kept.waiting_notes)?;
        list.set_aside = parse_items(kept.set_aside)?;
        Some(*list)
    }
}

fn parse_items(items: Vec<Box<RawValue>>) -> Option<Vec<Item>> {
    items.into_iter().map(Item::parse).collect()
}

impl Plaintext {
    /// An unknown `kind` is `None`, so a later version uses a new one for whatever an
    /// earlier reader must not ignore.
    fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            List,
            Ended,
        }
        #[derive(Deserialize)]
        struct Tag {
            kind: Kind,
        }
        match serde_json::from_slice::<Tag>(bytes).ok()?.kind {
            Kind::List => List::decode(bytes).map(|list| Self::List(Box::new(list))),
            Kind::Ended => Some(Self::Ended {}),
        }
    }
}

pub(super) struct Retained {
    pub(super) fingerprint: String,
    pub(super) stream_key: String,
    pub(super) floor: u64,
    pub(super) list: Option<List>,
}

pub(super) fn generation(text: &str) -> Option<u64> {
    let n = u64::try_from(text.parse::<i64>().ok()?).ok()?;
    (n.to_string() == text).then_some(n)
}

pub(super) fn address(id: &str, version: u64) -> bool {
    is_lower_hex_16_bytes(id) && (1..=MAX_ITEM_VERSION).contains(&version)
}

fn well_formed_notes<'a>(notes: impl IntoIterator<Item = &'a Note>) -> bool {
    let mut keys = BTreeSet::new();
    notes.into_iter().all(|note| {
        is_lower_hex_16_bytes(&note.owner)
            && address(&note.item_id, note.version)
            && keys.insert((&note.item_id, note.version))
    })
}

pub(super) fn load_retained(conn: &Connection, key: &MasterKey) -> rusqlite::Result<Vec<Retained>> {
    let mut stmt = conn.prepare(
        "SELECT fingerprint, stream_key, floor, envelope, corrupt FROM sync_retained_lists
         ORDER BY fingerprint",
    )?;
    let rows = stmt.query_map([], |row| decode_retained_row(row, key))?;
    rows.collect()
}

pub(super) fn load_retained_peer(
    conn: &Connection,
    key: &MasterKey,
    fingerprint: &str,
    stream_key: &str,
) -> rusqlite::Result<Option<Retained>> {
    conn.query_row(
        "SELECT fingerprint, stream_key, floor, envelope, corrupt FROM sync_retained_lists
         WHERE fingerprint = ?1 AND stream_key = ?2",
        params![fingerprint, stream_key],
        |row| decode_retained_row(row, key),
    )
    .optional()
}

fn decode_retained_row(row: &rusqlite::Row<'_>, key: &MasterKey) -> rusqlite::Result<Retained> {
    let fingerprint: String = row.get(0)?;
    let stream_key = row.get(1)?;
    let floor = generation(&row.get::<_, String>(2)?)
        .ok_or_else(|| rusqlite_err("invalid retained sync floor"))?;
    let blob: Vec<u8> = row.get(3)?;
    let corrupt: bool = row.get(4)?;
    let list = if corrupt {
        None
    } else {
        let binding = retained_binding_id(&fingerprint);
        envelope::open(
            key,
            &blob,
            &RecordBinding {
                credential_id: &binding,
                record_version: 1,
            },
        )
        .ok()
        .and_then(|bytes| List::decode_retained(&bytes))
    };
    Ok(Retained {
        fingerprint,
        stream_key,
        floor,
        list,
    })
}

fn seal_retained_list(
    key: &MasterKey,
    fingerprint: &str,
    list: &List,
) -> rusqlite::Result<Vec<u8>> {
    #[derive(Serialize)]
    struct RetainedList<'a> {
        kind: &'static str,
        #[serde(flatten)]
        list: &'a List,
        #[serde(skip_serializing_if = "<[_]>::is_empty")]
        waiting_notes: &'a [WaitingNote],
        #[serde(skip_serializing_if = "<[_]>::is_empty")]
        set_aside: &'a [Item],
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let retained = RetainedList {
        kind: "list",
        list,
        waiting_notes: &list.waiting_notes,
        set_aside: &list.set_aside,
    };
    serde_json::to_writer(&mut *bytes, &retained)
        .map_err(|_| rusqlite_err("sync retained list encoding failed"))?;
    envelope::seal(
        key,
        &bytes,
        &RecordBinding {
            credential_id: &retained_binding_id(fingerprint),
            record_version: 1,
        },
    )
    .map_err(|_| rusqlite_err("sync retained list seal failed"))
}

pub(super) fn reseal_retained_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    fingerprint: &str,
    list: &List,
) -> rusqlite::Result<()> {
    let blob = seal_retained_list(key, fingerprint, list)?;
    tx.execute(
        "UPDATE sync_retained_lists SET envelope = ?2 WHERE fingerprint = ?1",
        params![fingerprint, blob],
    )?;
    Ok(())
}

/// The writer left for good and its items were taken over. Remove its replace notes from
/// the retained list, and set the items aside that could not be taken over yet.
pub(super) fn close_retained_list_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    fingerprint: &str,
) -> rusqlite::Result<()> {
    for peer in load_retained(tx, key)? {
        let Some(mut list) = peer.list.filter(|_| peer.fingerprint == fingerprint) else {
            continue;
        };
        list.notes.clear();
        list.continued.clear();
        list.waiting_notes.clear();
        let (taken, left): (Vec<_>, Vec<_>) = std::mem::take(&mut list.items)
            .into_iter()
            .partition(|item| item.passable_name().is_some());
        list.items = taken;
        list.set_aside.extend(left);
        reseal_retained_tx(tx, key, fingerprint, &list)?;
    }
    Ok(())
}

// Lose the local association without telling peers to retire their items.
pub(in crate::store) fn discard_peer_name_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    name: SyncName<'_>,
) -> rusqlite::Result<()> {
    let name = ItemName::of(tx, name)?;
    let domain = name.domain;
    let (domain_text, id) = (name.as_name().parts().0, name.id.as_str());
    for peer in load_retained(tx, key)? {
        let Some(mut list) = peer.list else { continue };
        let mut discarded = Vec::new();
        for items in [&mut list.items, &mut list.set_aside] {
            items.retain(|item| {
                let named = item.is_named(domain, id);
                if named {
                    discarded.push(item.item_id.clone());
                }
                !named
            });
        }
        if !discarded.is_empty() {
            for item_id in discarded {
                // Keep the writer of an item this vault has sent a delete note for:
                // the note is pruned only once that writer acknowledges it.
                tx.execute(
                    "DELETE FROM sync_item_writers WHERE item_id = ?1 AND fingerprint = ?2
                     AND NOT EXISTS (SELECT 1 FROM sync_replace_notes n WHERE n.item_id = ?1)",
                    params![item_id, peer.fingerprint],
                )?;
            }
            reseal_retained_tx(tx, key, &peer.fingerprint, &list)?;
        }
    }
    for table in ["sync_name_backing", "sync_live_peer_refs", "sync_held_rows"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE domain = ?1 AND name = ?2"),
            params![domain_text, id],
        )?;
    }
    Ok(())
}

fn ignore_local_only_items(tx: &Transaction<'_>, list: &mut List) -> rusqlite::Result<()> {
    static LOGGED: std::sync::OnceLock<Mutex<BTreeSet<(Domain, String)>>> =
        std::sync::OnceLock::new();
    let local_only = this_computer_only::local_only(tx)?;
    list.items.retain(|item| {
        let Some(name) = item
            .name
            .as_ref()
            .filter(|name| local_only.contains(name.domain, &name.id))
        else {
            return true;
        };
        let mut logged = LOGGED.get_or_init(Mutex::default).lock().unwrap_or_else(|e| e.into_inner());
        if logged.insert((name.domain, name.id.clone())) {
            match name.domain {
                Domain::Credential => tracing::info!(credential_id = %name.id, "ignored sync item for this-computer-only credential"),
                Domain::Secret => tracing::info!(secret_name = %name.id, "ignored sync item for this-computer-only secret"),
            }
        }
        false
    });
    Ok(())
}

pub(super) fn prune_replace_notes(
    tx: &Transaction<'_>,
    retained: &[Retained],
    recipients: &[(&str, &str, &str)],
    is_current_peer: impl Fn(&str, &str, &str) -> bool,
) -> rusqlite::Result<bool> {
    let mut candidates = tx.prepare(
        "SELECT n.owner, n.item_id, n.version, n.handover, w.fingerprint
         FROM sync_replace_notes n JOIN sync_item_writers w USING (item_id)
         WHERE EXISTS (SELECT 1 FROM sync_peers p WHERE p.fingerprint = w.fingerprint AND p.removed = 0)
         UNION ALL
         SELECT n.owner, n.item_id, n.version, n.handover, NULL
         FROM sync_replace_notes n JOIN sync_retired_items r USING (item_id)",
    )?;
    let candidates = candidates
        .query_map([], |r| {
            Ok((
                Note {
                    owner: r.get(0)?,
                    item_id: r.get(1)?,
                    version: get_sql_uint(r, 2)?,
                    handover: r.get(3)?,
                },
                r.get::<_, Option<String>>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if candidates.is_empty() {
        return Ok(false);
    }

    let by_writer: BTreeMap<_, _> = retained
        .iter()
        .map(|p| (p.fingerprint.as_str(), p))
        .collect();
    let mut acks = Vec::new();
    for &(fingerprint, stream_key, box_id) in recipients {
        // A missing or no-longer-current list cannot acknowledge anything.
        let Some(list) = by_writer
            .get(fingerprint)
            .filter(|p| {
                p.stream_key == stream_key && is_current_peer(fingerprint, stream_key, box_id)
            })
            .and_then(|p| p.list.as_ref())
        else {
            return Ok(false);
        };
        if list.for_you.notes_done.is_empty() {
            return Ok(false);
        }
        acks.push(list.for_you.notes_done.iter().collect::<BTreeSet<_>>());
    }

    let mut changed = false;
    let mut drop =
        tx.prepare("DELETE FROM sync_replace_notes WHERE item_id = ?1 AND version = ?2")?;
    for (note, owner) in candidates {
        // The item id binds to the owner's fingerprint even if the owner moved boxes.
        // This vault never shows its own retired item again.
        let owner_done = owner.is_none_or(|owner| {
            by_writer
                .get(owner.as_str())
                .and_then(|p| p.list.as_ref())
                .is_some_and(|list| {
                    !list
                        .items
                        .iter()
                        .any(|item| item.item_id == note.item_id && item.version <= note.version)
                })
        });
        if acks.iter().all(|ack| ack.contains(&note)) && owner_done {
            changed |= drop.execute(params![note.item_id, sql_i64(note.version)?])? != 0;
        }
    }
    Ok(changed)
}

/// The name under which a writer's item ids stay recorded once that writer has
/// begun a new stream. The writer still owns them, but they are not part of its
/// present stream, so no feedback may name them to its present vault.
fn closed_stream_writer(fingerprint: &str, stream_key: &str) -> String {
    format!("{fingerprint}/{stream_key}")
}

/// Whether a recorded writer is this fingerprint, in its present or an earlier stream.
pub(super) fn same_writer(recorded: &str, fingerprint: &str) -> bool {
    recorded
        .strip_prefix(fingerprint)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn is_peer_id(conn: &Connection, item_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_item_writers WHERE item_id = ?1)",
        [item_id],
        |r| r.get(0),
    )
}

fn validate_feedback(conn: &Connection, feedback: &SyncFeedback) -> rusqlite::Result<bool> {
    if generation(&feedback.floor).is_none() || !well_formed_notes(&feedback.notes_done) {
        return Ok(false);
    }
    for entries in [
        feedback
            .held
            .iter()
            .map(|x| (x.item_id.as_str(), x.version))
            .collect::<Vec<_>>(),
        feedback
            .deleted
            .iter()
            .map(|x| (x.item_id.as_str(), x.version))
            .collect(),
        feedback
            .regressed
            .iter()
            .map(|x| (x.item_id.as_str(), x.version))
            .collect(),
    ] {
        let mut ids = BTreeSet::new();
        for (id, version) in entries {
            // An unknown id can be evidence of a restored local backup. An id
            // this vault already knows belongs to another writer never can be.
            if !address(id, version) || !ids.insert(id) || is_peer_id(conn, id)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn validate_list(
    tx: &Connection,
    ctx: &SyncReadContext<'_>,
    list: &List,
    prior: Option<&List>,
) -> rusqlite::Result<Result<Vec<Regression>, SyncRejection>> {
    let invalid = Ok(Err(SyncRejection::InvalidList));
    if generation(&list.generation) != Some(ctx.generation)
        || list
            .abandon_id
            .as_deref()
            .is_some_and(|id| !is_lower_hex_16_bytes(id))
        || !well_formed_notes(
            list.notes
                .iter()
                .chain(list.waiting_notes.iter().map(|note| &note.frame)),
        )
        || !validate_feedback(tx, &list.for_you)?
    {
        return invalid;
    }
    let mut ids = BTreeSet::new();
    let mut regressions = Vec::new();
    let prior = prior
        .into_iter()
        .flat_map(|list| &list.items)
        .map(|item| (item.item_id.as_str(), item))
        .collect::<BTreeMap<_, _>>();
    let mut known = tx.prepare(
        "SELECT fingerprint, last_version, omitted FROM sync_item_writers WHERE item_id = ?1",
    )?;
    let mut local = tx.prepare(
        "SELECT EXISTS(SELECT 1 FROM sync_owned_items WHERE item_id = ?1
                       UNION ALL SELECT 1 FROM sync_retired_items WHERE item_id = ?1)",
    )?;
    for item in &list.items {
        if item.owner != ctx.writer_box
            || !address(&item.item_id, item.version)
            || !ids.insert(item.item_id.as_str())
            || !(0..=MAX_ITEM_VERSION as i64).contains(&item.created_at_ms)
            || item.from.as_ref().is_some_and(|source| {
                item.version != 1
                    || source.item_id == item.item_id
                    || !is_lower_hex_16_bytes(&source.owner)
                    || !address(&source.item_id, source.version)
            })
            || local.query_row([&item.item_id], |r| r.get::<_, bool>(0))?
        {
            return invalid;
        }
        if let Some((fingerprint, version, omitted)) = known
            .query_row([&item.item_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    get_sql_uint::<u64>(r, 1)?,
                    r.get::<_, bool>(2)?,
                ))
            })
            .optional()?
        {
            if !same_writer(&fingerprint, ctx.fingerprint) {
                return invalid;
            }
            let changed = prior
                .get(item.item_id.as_str())
                .is_some_and(|old| item.contradicts(old, version));
            let kind = if omitted {
                Some(RegressionKind::Deleted)
            } else if item.version < version || changed {
                Some(RegressionKind::Held)
            } else {
                None
            };
            if let Some(kind) = kind {
                regressions.push(Regression {
                    item_id: item.item_id.clone(),
                    version,
                    kind,
                });
            }
        }
    }
    // Include ids in the incoming list in the scope check, even on first receipt.
    let feedback = &list.for_you;
    if feedback
        .held
        .iter()
        .chain(&feedback.deleted)
        .any(|x| ids.contains(x.item_id.as_str()))
        || feedback
            .regressed
            .iter()
            .any(|x| ids.contains(x.item_id.as_str()))
    {
        return invalid;
    }
    regressions.sort_by(|a, b| a.item_id.cmp(&b.item_id));
    Ok(Ok(regressions))
}

/// Only restore facts from a verified peer list; no item values or replace notes.
pub struct SyncRestoreFeedback {
    pub(super) fingerprint: String,
    pub(super) stream_key: String,
    pub(super) writer_box: String,
    pub(super) own_box: String,
    pub(super) generation: u64,
    floor: u64,
    held: Vec<ItemVersion>,
    deleted: Vec<ItemVersion>,
    regressed: Vec<Regression>,
}

impl SyncRestoreFeedback {
    pub fn floor(&self) -> u64 {
        self.floor
    }

    pub fn held(&self) -> impl Iterator<Item = (&str, u64)> {
        self.held.iter().map(|x| (x.item_id.as_str(), x.version))
    }

    pub fn deleted(&self) -> impl Iterator<Item = (&str, u64)> {
        self.deleted.iter().map(|x| (x.item_id.as_str(), x.version))
    }

    pub fn regressed(&self) -> impl Iterator<Item = (&str, u64)> {
        self.regressed
            .iter()
            .map(|x| (x.item_id.as_str(), x.version))
    }
}

fn record_peer(tx: &Transaction<'_>, ctx: &SyncReadContext<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_peers (fingerprint, stream_key, box, read_generation)
         VALUES (?1, ?2, ?3, ?4) ON CONFLICT(fingerprint, stream_key) DO UPDATE SET
         box = excluded.box, read_generation = excluded.read_generation",
        params![
            ctx.fingerprint,
            ctx.stream_key,
            ctx.writer_box,
            ctx.generation.to_string()
        ],
    )?;
    Ok(())
}

pub(super) fn set_condition(
    tx: &Transaction<'_>,
    fingerprint: &str,
    stream_key: &str,
    reason: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_conditions (fingerprint, stream_key, reason, count, active)
         VALUES (?1, ?2, ?3, 1, 1) ON CONFLICT DO UPDATE SET count = count + 1, active = 1",
        params![fingerprint, stream_key, reason],
    )?;
    Ok(())
}

fn reject(
    tx: &Transaction<'_>,
    ctx: &SyncReadContext<'_>,
    reason: SyncRejection,
    regressions: &[Regression],
) -> rusqlite::Result<SyncApplyOutcome> {
    record_peer(tx, ctx)?;
    set_condition(tx, ctx.fingerprint, ctx.stream_key, reason.reason())?;
    let regressions = serde_json::to_string(regressions)
        .map_err(|_| rusqlite_err("sync feedback encoding failed"))?;
    tx.execute(
        "UPDATE sync_peers SET regressions = ?3 WHERE fingerprint = ?1 AND stream_key = ?2",
        params![ctx.fingerprint, ctx.stream_key, regressions],
    )?;
    Ok(SyncApplyOutcome::Rejected(reason))
}

pub(super) fn remember_deletion(
    tx: &Transaction<'_>,
    id: &str,
    version: u64,
    cause: &str,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_deletion_memory (item_id, version, cause, seen_at_ms) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(item_id, version, cause) DO UPDATE SET seen_at_ms = MAX(seen_at_ms, excluded.seen_at_ms)",
        params![id, sql_i64(version)?, cause, now],
    )?;
    Ok(())
}

/// Remember every note of the retained lists. Notes that waited for this build are new; the
/// others were remembered when their list was applied.
pub(super) fn remember_notes_tx(
    tx: &Transaction<'_>,
    retained: &[Retained],
    now: i64,
) -> rusqlite::Result<()> {
    for note in retained
        .iter()
        .filter_map(|peer| peer.list.as_ref())
        .flat_map(|list| &list.notes)
    {
        remember_note(tx, note, now)?;
    }
    Ok(())
}

fn remember_note(tx: &Transaction<'_>, note: &Note, now: i64) -> rusqlite::Result<()> {
    let cause = if note.handover { "handover" } else { "note" };
    remember_deletion(tx, &note.item_id, note.version, cause, now)
}

fn remember_history(
    tx: &Transaction<'_>,
    ctx: &SyncReadContext<'_>,
    list: &List,
    handed_over: bool,
    now: i64,
) -> rusqlite::Result<()> {
    let set_aside = list
        .set_aside
        .iter()
        .map(|item| &item.item_id)
        .collect::<BTreeSet<_>>();
    let incoming = list
        .items
        .iter()
        .map(|item| &item.item_id)
        .collect::<BTreeSet<_>>();
    let mut stmt = tx.prepare(
        "SELECT item_id, last_version FROM sync_item_writers WHERE fingerprint = ?1 AND omitted = 0",
    )?;
    let known = stmt.query_map([ctx.fingerprint], |r| {
        Ok((r.get::<_, String>(0)?, get_sql_uint::<u64>(r, 1)?))
    })?;
    let known = known.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut taken_over = tx.prepare(
        "SELECT EXISTS(SELECT 1 FROM sync_deletion_memory
                       WHERE item_id = ?1 AND version >= ?2 AND cause = 'handover')",
    )?;
    for (id, version) in known {
        if incoming.contains(&id) {
            continue;
        }
        // Nobody has taken over an item that was set aside. If it counted as deleted, its
        // owner would read that as an answer and give up the value it still has.
        if !set_aside.contains(&id) {
            // An item that another vault took over leaves its owner's list too. That is
            // no deletion: the copy made from it stays good.
            let moved = handed_over
                || list.continued.iter().any(|entry| entry.item_id == id)
                || list
                    .notes
                    .iter()
                    .any(|note| note.handover && note.item_id == id && note.version >= version)
                || taken_over.query_row(params![id, sql_i64(version)?], |r| r.get(0))?;
            remember_deletion(
                tx,
                &id,
                version,
                if moved { "handover" } else { "omission" },
                now,
            )?;
        }
        tx.execute(
            "UPDATE sync_item_writers SET omitted = 1 WHERE item_id = ?1",
            [&id],
        )?;
    }
    for item in &list.items {
        tx.execute(
            "INSERT INTO sync_item_writers (item_id, fingerprint, last_version) VALUES (?1, ?2, ?3)
             ON CONFLICT(item_id) DO UPDATE SET last_version = excluded.last_version",
            params![item.item_id, ctx.fingerprint, sql_i64(item.version)?],
        )?;
    }
    for note in &list.notes {
        remember_note(tx, note, now)?;
    }
    Ok(())
}

/// What the writer's earlier list leaves behind that this vault must keep itself: items
/// set aside before, and, once the writer started over, the ones nobody could take over.
fn left_behind(
    prior: &Retained,
    incoming: &List,
    started_over: bool,
    suppressed: impl Fn(&str, u64) -> bool,
) -> Vec<Item> {
    let Some(list) = &prior.list else {
        return Vec::new();
    };
    let listed: BTreeSet<&str> = incoming
        .items
        .iter()
        .map(|item| item.item_id.as_str())
        .collect();
    let left = list
        .items
        .iter()
        .filter(|item| started_over && item.passable_name().is_none());
    list.set_aside
        .iter()
        .chain(left)
        .filter(|item| {
            !listed.contains(item.item_id.as_str()) && !suppressed(&item.item_id, item.version)
        })
        .cloned()
        .collect()
}

/// Runs only after whole-list and history validation, and before replacing the
/// writer's retained list. The hook must perform hand-over using the old list
/// in this transaction; an error rolls back both hand-over and receipt. No
/// retained row means first contact; a retained row with no decoded list means
/// the old list is unreadable. The set names items the writer still publishes
/// itself, which need no hand-over.
pub(super) type HandOverHook<'a> = dyn FnMut(
        &Transaction<'_>,
        &[Retained],
        Option<&Retained>,
        &BTreeSet<String>,
    ) -> rusqlite::Result<()>
    + 'a;

impl EncryptedStore {
    /// Validate the latest entry for a current peer before using its restore facts.
    /// The caller must verify the binding, keys and envelope before using the entry.
    /// This does not apply the entry, advance its floor or acknowledge row holds.
    pub fn sync_restore_feedback_from_verified_list(
        &self,
        ctx: &SyncReadContext<'_>,
        plaintext: &[u8],
    ) -> Result<Option<SyncRestoreFeedback>, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let Some(Plaintext::List(list)) = Plaintext::decode(plaintext) else {
                return Ok(None);
            };
            if ctx.generation == 0 {
                return Ok(None);
            }
            let retained = load_retained(conn, &self.key)?;
            let prior = retained
                .iter()
                .find(|peer| peer.fingerprint == ctx.fingerprint);
            let prior_list = prior.and_then(|peer| peer.list.as_ref());
            if prior.is_some_and(|p| p.stream_key == ctx.stream_key && ctx.generation < p.floor)
                || !matches!(validate_list(conn, ctx, &list, prior_list)?, Ok(r) if r.is_empty())
            {
                return Ok(None);
            }
            let facts = if prior
                .is_some_and(|p| p.stream_key == ctx.stream_key && ctx.generation == p.floor)
            {
                // A replay cannot replace the feedback that was already applied at this generation.
                let Some(prior) = prior_list else {
                    return Ok(None);
                };
                &prior.for_you
            } else {
                &list.for_you
            };
            let floor = generation(&facts.floor)
                .ok_or_else(|| rusqlite_err("invalid sync feedback floor"))?;
            Ok(Some(SyncRestoreFeedback {
                fingerprint: ctx.fingerprint.to_owned(),
                stream_key: ctx.stream_key.to_owned(),
                writer_box: ctx.writer_box.to_owned(),
                own_box: ctx.own_box.to_owned(),
                generation: ctx.generation,
                floor,
                held: facts.held.clone(),
                deleted: facts.deleted.clone(),
                regressed: facts.regressed.clone(),
            }))
        })?)
    }

    /// Apply a verified envelope's plaintext. All serving effects commit with
    /// the retained list and its floor. Refusals only update diagnostics and
    /// regression feedback. A writer's new abandonment id signals that the
    /// writer restored a backup; receipt waits for hand-over of its old items.
    pub fn apply_verified_sync_list(
        &self,
        ctx: &SyncReadContext<'_>,
        plaintext: &[u8],
    ) -> Result<SyncApplyOutcome, StoreOpError> {
        let (outcome, _) = self.fenced_write_after_commit(
            |tx| self.apply_verified_sync_list_tx(tx, ctx, plaintext, None),
            |(_, credentials)| {
                for id in credentials {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(outcome)
    }

    pub(super) fn apply_verified_sync_list_tx(
        &self,
        tx: &Transaction<'_>,
        ctx: &SyncReadContext<'_>,
        plaintext: &[u8],
        hand_over: Option<&mut HandOverHook<'_>>,
    ) -> rusqlite::Result<(SyncApplyOutcome, Vec<String>)> {
        let mut retained = load_retained(tx, &self.key)?;
        let prior_index = retained
            .iter()
            .position(|peer| peer.fingerprint == ctx.fingerprint);
        let prior = prior_index.map(|index| &retained[index]);
        if let Some(peer) = prior.filter(|peer| peer.stream_key == ctx.stream_key) {
            if ctx.generation < peer.floor
                || !reread::take_reread_tx(tx, ctx.fingerprint, ctx.stream_key)?
                    && ctx.generation == peer.floor
            {
                return Ok((SyncApplyOutcome::Replay, Vec::new()));
            }
        }
        let mut list = match Plaintext::decode(plaintext) {
            Some(Plaintext::Ended {}) => {
                record_peer(tx, ctx)?;
                return Ok((SyncApplyOutcome::Ended, Vec::new()));
            }
            Some(Plaintext::List(list)) if ctx.generation != 0 => *list,
            _ => {
                return Ok((
                    reject(tx, ctx, SyncRejection::InvalidList, &[])?,
                    Vec::new(),
                ))
            }
        };
        let prior_list = prior.and_then(|peer| peer.list.as_ref());
        match validate_list(tx, ctx, &list, prior_list)? {
            Err(reason) => return Ok((reject(tx, ctx, reason, &[])?, Vec::new())),
            Ok(regressions) if !regressions.is_empty() => {
                return Ok((
                    reject(tx, ctx, SyncRejection::HistoryRegressed, &regressions)?,
                    Vec::new(),
                ));
            }
            Ok(_) => {}
        }
        // A known computer with another fleet-record key is a new participant: its
        // vault may have been replaced by an empty one. What its new list lacks was
        // not deleted by anyone, so the old stream's values are handed over first.
        let new_stream = prior.is_some_and(|peer| peer.stream_key != ctx.stream_key);
        let mut new_abandon = false;
        if let Some(id) = &list.abandon_id {
            new_abandon = !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_peer_abandons WHERE fingerprint = ?1 AND stream_key = ?2 AND abandon_id = ?3)",
                params![ctx.fingerprint, ctx.stream_key, id], |r| r.get::<_, bool>(0),
            )?;
        }
        let now = now_ms();
        // After an abandonment every earlier id is dead. A writer that only changed
        // its key keeps publishing its items, and those stay its own.
        let continued: BTreeSet<String> = if new_abandon {
            BTreeSet::new()
        } else {
            list.items.iter().map(|item| item.item_id.clone()).collect()
        };
        let leaves_items = prior.is_some_and(|peer| {
            peer.list.as_ref().is_none_or(|old| {
                old.notes.iter().any(|note| !list.notes.contains(note))
                    || old
                        .items
                        .iter()
                        .any(|item| !continued.contains(&item.item_id))
            })
        });
        if new_abandon || (new_stream && leaves_items) {
            let Some(hand_over) = hand_over else {
                return Ok((SyncApplyOutcome::HandOverPending, Vec::new()));
            };
            if let Some(prior) = prior.filter(|peer| peer.list.is_none()) {
                identity::adopt_unreadable_rows_tx(tx, &self.key, prior, &continued, now)?;
            }
            hand_over(tx, &retained, prior, &continued)?;
        }
        if let Some(id) = list.abandon_id.as_ref().filter(|_| new_abandon) {
            tx.execute(
                "INSERT INTO sync_peer_abandons VALUES (?1, ?2, ?3)",
                params![ctx.fingerprint, ctx.stream_key, id],
            )?;
        }

        if prior.is_some_and(|peer| peer.list.is_none()) {
            tx.execute(
                "INSERT INTO sync_conditions (fingerprint, stream_key, reason, count, active, last_at_ms)
                 VALUES (?1, ?2, 'retained_repaired', 1, 0, ?3) ON CONFLICT DO UPDATE SET
                 count = count + 1, last_at_ms = excluded.last_at_ms",
                params![ctx.fingerprint, ctx.stream_key, now],
            )?;
        }
        if let Some(prior) = prior {
            let suppressed = live::live_suppression(tx, &retained)?;
            list.set_aside = left_behind(prior, &list, new_abandon || new_stream, suppressed);
        }
        // History covers the whole list. A name this computer keeps to itself is
        // ignored, not omitted by its writer.
        remember_history(tx, ctx, &list, new_abandon || new_stream, now)?;
        if let Some(prior) = prior.filter(|_| new_stream) {
            tx.execute(
                "UPDATE sync_item_writers SET fingerprint = ?2 WHERE fingerprint = ?1 AND omitted = 1",
                params![
                    ctx.fingerprint,
                    closed_stream_writer(ctx.fingerprint, &prior.stream_key)
                ],
            )?;
        }
        ignore_local_only_items(tx, &mut list)?;
        record_peer(tx, ctx)?;
        tx.execute(
            "UPDATE sync_peers SET regressions = NULL WHERE fingerprint = ?1 AND stream_key = ?2",
            params![ctx.fingerprint, ctx.stream_key],
        )?;
        tx.execute(
            "UPDATE sync_conditions SET active = 0 WHERE fingerprint = ?1 AND active = 1
             AND reason IN ('list_rejected', 'history_regressed', 'retained_unreadable')",
            [ctx.fingerprint],
        )?;
        tx.execute(
            "UPDATE sync_state SET previous_box = current_box, current_box = ?1
             WHERE singleton = 1 AND current_box IS NOT ?1",
            [ctx.own_box],
        )?;
        let blob = seal_retained_list(&self.key, ctx.fingerprint, &list)?;
        tx.execute(
            "DELETE FROM sync_retained_lists WHERE fingerprint = ?1",
            [ctx.fingerprint],
        )?;
        tx.execute(
            "INSERT INTO sync_retained_lists (fingerprint, stream_key, floor, envelope)
             VALUES (?1, ?2, ?3, ?4)",
            params![ctx.fingerprint, ctx.stream_key, list.generation, blob],
        )?;
        if let Some(index) = prior_index {
            retained.remove(index);
        }
        retained.push(Retained {
            fingerprint: ctx.fingerprint.to_owned(),
            stream_key: ctx.stream_key.to_owned(),
            floor: ctx.generation,
            list: Some(list),
        });
        if let Some(list) = retained.last().and_then(|peer| peer.list.as_ref()) {
            super::abandon::release_sync_holds_tx(tx, &self.key, ctx, &list.for_you, &retained)?;
        }
        super::replacement::observe(tx, ctx, new_abandon)?;
        let updated = self.sync_materialize_tx(tx, &retained, ctx.own_box, Some(ctx), now)?;
        Ok((SyncApplyOutcome::Applied, updated))
    }

    /// Assemble local facts for the verified recipient's present stream. Ids from
    /// an earlier stream of the same computer are left out: a vault that replaced
    /// the earlier one never created them.
    pub fn sync_feedback_for(
        &self,
        fingerprint: &str,
        stream_key: &str,
    ) -> Result<SyncFeedback, StoreOpError> {
        Ok(self
            .store
            .with_conn(|conn| self.sync_feedback_from_conn(conn, fingerprint, stream_key))?)
    }

    pub(super) fn sync_feedback_from_conn(
        &self,
        conn: &Connection,
        fingerprint: &str,
        stream_key: &str,
    ) -> rusqlite::Result<SyncFeedback> {
        let retained = load_retained(conn, &self.key)?;
        let retained = retained.iter().find(|peer| peer.fingerprint == fingerprint);
        let peer = retained.filter(|peer| peer.stream_key == stream_key);
        let floor = peer.map_or(0, |peer| peer.floor);
        // Until the new stream's first list applies, the open ids are the old stream's.
        let open = if retained.is_none() || peer.is_some() {
            fingerprint
        } else {
            ""
        };
        let mut held = Vec::new();
        let mut notes_done = Vec::new();
        if let Some(list) = peer.and_then(|peer| peer.list.as_ref()) {
            let mut remembered = conn.prepare(
                    "SELECT EXISTS(SELECT 1 FROM sync_deletion_memory WHERE item_id = ?1 AND version >= ?2)",
                )?;
            for item in &list.items {
                if !remembered.query_row(params![item.item_id, sql_i64(item.version)?], |r| {
                    r.get::<_, bool>(0)
                })? {
                    held.push(ItemVersion {
                        item_id: item.item_id.clone(),
                        version: item.version,
                    });
                }
            }
            held.sort_by(|a, b| a.item_id.cmp(&b.item_id));
            for note in &list.notes {
                if remembered.query_row(params![note.item_id, sql_i64(note.version)?], |r| {
                    r.get::<_, bool>(0)
                })? {
                    notes_done.push(note.clone());
                }
            }
            notes_done.sort_by(|a, b| (&a.item_id, a.version).cmp(&(&b.item_id, b.version)));
        }
        let mut stmt = conn.prepare(
                "SELECT d.item_id, max(d.version) FROM sync_deletion_memory d JOIN sync_item_writers w USING(item_id)
                 WHERE w.fingerprint IN (?1, ?2) GROUP BY d.item_id ORDER BY d.item_id",
            )?;
        let closed = closed_stream_writer(fingerprint, stream_key);
        let deleted = stmt
            .query_map([open, &closed], |r| {
                Ok(ItemVersion {
                    item_id: r.get(0)?,
                    version: get_sql_uint::<u64>(r, 1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let regressed = conn
            .query_row(
                "SELECT regressions FROM sync_peers WHERE fingerprint = ?1 AND stream_key = ?2",
                params![fingerprint, stream_key],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten()
            .map(|data| {
                serde_json::from_str(&data)
                    .map_err(|_| rusqlite_err("invalid stored sync regressions"))
            })
            .transpose()?
            .unwrap_or_default();
        Ok(SyncFeedback {
            floor: floor.to_string(),
            held,
            deleted,
            notes_done,
            regressed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod copies {
        include!("store_sync_copies_tests.rs");
    }
    use crate::store::{
        sync_local::tests::{count, item_meta},
        taxonomy_tests::rig,
        SyncResolveCandidate,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::{json, Value};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HERE: &str = "cccccccccccccccccccccccccccccccc";
    const X: &str = "11111111111111111111111111111111";
    const Y: &str = "22222222222222222222222222222222";
    const Z: &str = "33333333333333333333333333333333";
    const ID: &str = "apikey:example";
    const OTHER: &str = "apikey:other";

    fn credential(item_id: &str, owner: &str, id: &str, version: u64, payload: &[u8]) -> Value {
        json!({"item_id":item_id,"owner":owner,"name":{"domain":"credential","id":id},
            "version":version,"created_at_ms":10,"value":{"kind":"api_key","payload":STANDARD.encode(payload),"provider_ids":[]}})
    }

    fn secret(owner: &str, version: u64, path: &str, material: &[u8]) -> Value {
        let material = crate::agent_secret::SecretMaterial::ApiKey(material.to_vec().into());
        let frame = crate::agent_secret::deposit_plaintext(&material);
        json!({"item_id":if owner == A { X } else { Y },"owner":owner,"name":{"domain":"secret","id":"demo"},
            "version":version,"created_at_ms":10,"value":{"kind":"agent_api_key","scope":{
                "host":"x.test","path_prefix":path,"location":"authorization_bearer"},"material":STANDARD.encode(frame.expose())}})
    }

    #[test]
    fn sync_secret_members_on_an_equal_winner_with_another_lineage_end_old_permissions() {
        let (_root, store) = rig("sync-secret-equal-identities", 65);
        let mut original = secret(B, 1, "", b"same");
        original["value"]["lineage"] = json!(B);
        original["value"]["rule_ids"] = json!([Y]);
        assert_eq!(
            receive(&store, B, 1, &list(1, &[original], &[])),
            SyncApplyOutcome::Applied
        );
        let metadata = || {
            store
                .with_raw_conn(|conn| {
                    conn.query_row(
                        "SELECT a.incarnation, lineage, local_id, sync_id FROM agent_secrets a
                 JOIN agent_secret_rules USING (incarnation) WHERE a.name = 'demo'",
                        [],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                            ))
                        },
                    )
                })
                .unwrap()
        };
        let initial = metadata();
        assert_eq!(initial.1, B);
        assert_eq!(initial.3, Y);
        assert_ne!(initial.2, Y);
        store.fenced_write(|tx| {
            tx.execute("INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
                        scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256, covered)
                        VALUES ('grant', 'demo', ?1, 'owner', 'head', 'ref', 'scope', 'permanent', 0, 0, 'hash', ?2)",
                params![initial.0, json!([initial.2]).to_string()])
        }).unwrap();
        let mut stronger_candidate = secret(A, 1, "", b"same");
        stronger_candidate["value"]["lineage"] = json!(A);
        stronger_candidate["value"]["rule_ids"] = json!([X]);
        assert_eq!(
            receive(&store, A, 1, &list(1, &[stronger_candidate], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(text(&store, "SELECT item_id FROM sync_name_backing"), X);
        let current = metadata();
        assert_ne!(current.0, initial.0);
        assert_eq!(current.1, A);
        assert_ne!(current.2, initial.2);
        assert_ne!(current.2, X);
        assert_eq!(current.3, X);
        assert_eq!(
            store
                .with_raw_conn(|conn| conn.query_row(
                    "SELECT count(*) FROM secret_grants WHERE grant_id = 'grant'",
                    [],
                    |r| r.get::<_, i64>(0),
                ))
                .unwrap(),
            0
        );
    }

    #[test]
    fn sync_secret_members_upgrade_one_version_while_a_bad_pair_only_waits() {
        let (_root, store) = rig("sync-secret-members-wait", 65);
        let mut valid = secret(A, 1, "", b"valid");
        assert_eq!(
            receive(&store, A, 1, &list(1, &[valid.clone()], &[])),
            SyncApplyOutcome::Applied
        );
        valid["value"]["lineage"] = json!(format!("{X}@1"));
        valid["value"]["rule_ids"] = json!([null]);
        let mut waiting = secret(A, 1, "", b"other");
        waiting["item_id"] = json!(Y);
        waiting["name"]["id"] = json!("waiting");
        waiting["value"]["lineage"] = json!(B);
        assert_eq!(
            receive(&store, A, 2, &list(2, &[valid, waiting], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(count(&store, "agent_secrets"), 1);
        let feedback = feedback(&store, A);
        // Feedback acknowledges retention, not whether the item can serve a value.
        assert_eq!(
            feedback["held"],
            json!([{"item_id":X,"version":1},{"item_id":Y,"version":1}])
        );
        assert_eq!(feedback["regressed"], json!([]));
        assert!(store
            .with_raw_conn(|conn| store.sync_update_needed(conn, SyncName::Secret("waiting")))
            .unwrap());
        assert!(!store
            .with_raw_conn(|conn| store.sync_update_needed(conn, SyncName::Secret("demo")))
            .unwrap());
    }

    #[test]
    fn sync_secret_members_follow_the_value_chosen_or_handed_over() {
        use crate::store::sync_local::tests::item_value;

        let (_root, store) = rig("sync-secret-members-choice", 65);
        for (writer, material) in [(A, b"left".as_slice()), (B, b"right".as_slice())] {
            let mut item = secret(writer, 1, "", material);
            item["value"]["lineage"] = json!(writer);
            item["value"]["rule_ids"] = json!([if writer == A { X } else { Y }]);
            assert_eq!(
                receive(&store, writer, 1, &list(1, &[item], &[])),
                SyncApplyOutcome::Applied
            );
        }
        store
            .resolve_sync_candidate(
                &SyncResolve {
                    id: "secret:demo".into(),
                    keep: Y.into(),
                    candidates: None,
                },
                "test",
            )
            .unwrap();
        let chosen = item_value(&store, SyncName::Secret("demo"));
        assert_eq!(chosen["lineage"], B);
        assert_eq!(chosen["rule_ids"], json!([Y]));
        assert_eq!(
            text(
                &store,
                "SELECT lineage FROM agent_secrets WHERE name = 'demo'"
            ),
            B
        );

        let (_root, store) = rig("sync-secret-members-handover", 66);
        ready(&store);
        let mut item = secret(A, 1, "", b"handover");
        item["value"]["lineage"] = json!(A);
        item["value"]["rule_ids"] = json!([X]);
        assert_eq!(
            current_receive(&store, "pair", 1, &list(1, &[item], &[])).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        let mut next = list(2, &[], &[]);
        next["abandon_id"] = json!(B);
        assert_eq!(
            current_receive(&store, "pair", 2, &next).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        let handed_over = item_value(&store, SyncName::Secret("demo"));
        assert_eq!(handed_over["lineage"], A);
        assert_eq!(handed_over["rule_ids"], json!([X]));
        assert_eq!(
            text(
                &store,
                "SELECT lineage FROM agent_secrets WHERE name = 'demo'"
            ),
            A
        );
    }

    #[test]
    fn credential_lineage_survives_retention_and_hand_over() {
        use crate::store::sync_local::tests::item_value;

        let (_root, store) = rig("sync-credential-lineage-handover", 66);
        ready(&store);
        let id = "apikey:openai";
        let mut item = credential(X, A, id, 1, b"fixture");
        item["value"]["lineage"] = json!(Y);
        assert_eq!(
            current_receive(&store, "pair", 1, &list(1, &[item], &[])).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        let mut next = list(2, &[], &[]);
        next["abandon_id"] = json!(B);
        assert_eq!(
            current_receive(&store, "pair", 2, &next).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        assert_eq!(item_value(&store, SyncName::Credential(id))["lineage"], Y);
        assert_eq!(
            text(&store, "SELECT credential_lineage FROM sync_name_backing"),
            Y
        );
    }

    #[test]
    fn credential_lineage_with_an_invalid_id_is_held_without_installing_it() {
        let (_root, store) = rig("sync-invalid-credential-lineage", 67);
        let id = "apikey:openai";
        let mut item = credential(X, A, id, 1, b"fixture");
        item["value"]["lineage"] = json!("not-an-item-id");
        assert_eq!(
            receive(&store, A, 1, &list(1, &[item], &[])),
            SyncApplyOutcome::Applied
        );
        assert!(matches!(store.get(id), Err(StoreOpError::NotFound)));
        assert!(store
            .with_raw_conn(|conn| store.sync_update_needed(conn, SyncName::Credential(id)))
            .unwrap());
    }

    fn list(generation: u64, items: &[Value], notes: &[Value]) -> Value {
        json!({"kind":"list","generation":generation.to_string(),"items":items,"notes":notes,
           "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}})
    }

    fn receive(
        store: &EncryptedStore,
        owner: &str,
        generation: u64,
        value: &Value,
    ) -> SyncApplyOutcome {
        receive_as(store, owner, owner, "pair", generation, value).unwrap()
    }

    fn receive_as(
        store: &EncryptedStore,
        owner: &str,
        fingerprint: &str,
        stream_key: &str,
        generation: u64,
        value: &Value,
    ) -> Result<SyncApplyOutcome, StoreOpError> {
        store.apply_verified_sync_list(
            &SyncReadContext {
                fingerprint,
                stream_key,
                writer_box: owner,
                own_box: HERE,
                generation,
            },
            &serde_json::to_vec(value).unwrap(),
        )
    }

    fn feedback(store: &EncryptedStore, owner: &str) -> Value {
        serde_json::to_value(store.sync_feedback_for(owner, "pair").unwrap()).unwrap()
    }

    fn text(store: &EncryptedStore, sql: &str) -> String {
        store
            .with_raw_conn(|conn| conn.query_row(sql, [], |r| r.get(0)))
            .unwrap()
    }

    fn payload(store: &EncryptedStore, id: &str, expected: &[u8]) {
        assert!(store.get(id).unwrap().payload.expose() == expected);
    }

    const NOTE_RECIPIENTS: [(&str, &str, &str); 2] = [(A, "pair", A), (B, "pair", B)];

    fn make_replace_note(store: &EncryptedStore, owner: &str, item_id: &str, id: &str) -> Value {
        assert_eq!(
            receive(
                store,
                owner,
                1,
                &list(1, &[credential(item_id, owner, id, 1, b"peer")], &[])
            ),
            SyncApplyOutcome::Applied
        );
        store
            .remove_audited(id, AuditCtx::vault(AuditOp::Remove))
            .unwrap();
        json!({"item_id":item_id,"version":1,"owner":owner})
    }

    #[test]
    fn sync_feedback_holds_only_versions_above_local_deletion_memory() {
        let (_root, store) = rig("sync-feedback-deleted", 67);
        let old_version = json!([{"item_id": X, "version": 1}]);
        assert_eq!(
            receive(
                &store,
                A,
                1,
                &list(1, &[credential(X, A, ID, 1, b"before")], &[])
            ),
            SyncApplyOutcome::Applied,
        );
        assert_eq!(feedback(&store, A)["held"], old_version);

        store
            .remove_audited(ID, AuditCtx::vault(AuditOp::Remove))
            .unwrap();
        let after_delete = feedback(&store, A);
        assert_eq!(after_delete["floor"], "1");
        assert_eq!(after_delete["deleted"], old_version);
        assert_eq!(after_delete["held"], json!([]));

        assert_eq!(
            receive(
                &store,
                A,
                2,
                &list(2, &[credential(X, A, ID, 2, b"newer")], &[])
            ),
            SyncApplyOutcome::Applied,
        );
        let after_republish = feedback(&store, A);
        assert_eq!(after_republish["deleted"], old_version);
        assert_eq!(
            after_republish["held"],
            json!([{"item_id": X, "version": 2}])
        );
    }

    fn receive_with_acks(
        store: &EncryptedStore,
        peer: &str,
        generation: u64,
        items: &[Value],
        acks: &[Value],
    ) {
        let mut incoming = list(generation, items, &[]);
        incoming["for_you"]["notes_done"] = json!(acks);
        assert_eq!(
            receive(store, peer, generation, &incoming),
            SyncApplyOutcome::Applied
        );
    }

    #[test]
    fn replace_note_waits_for_every_recipients_latest_acknowledgement() {
        let (_root, store) = rig("sync-note-all-recipients", 74);
        let note = make_replace_note(&store, A, X, ID);
        let ack = std::slice::from_ref(&note);
        receive_with_acks(&store, A, 2, &[], ack);
        receive_with_acks(&store, B, 1, &[], ack);
        receive_with_acks(&store, B, 2, &[], &[]);
        assert!(!store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |_, _, _| true, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 1);

        receive_with_acks(&store, B, 3, &[], ack);
        assert!(!store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |fp, _, _| fp == A, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 1);
        assert!(store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |_, _, _| true, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 0);
    }

    #[test]
    fn replace_note_drops_after_all_acknowledge_and_owner_omits_item() {
        let (_root, store) = rig("sync-note-omission", 75);
        let note = make_replace_note(&store, A, X, ID);
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "local", b"kept".to_vec(), None);
        store.create(OTHER, &record).unwrap();
        let ack = std::slice::from_ref(&note);
        receive_with_acks(&store, A, 2, &[], ack);
        receive_with_acks(&store, B, 1, &[], ack);
        assert_eq!(count(&store, "sync_replace_notes"), 1);
        let before = (feedback(&store, A), feedback(&store, B));
        let incarnation = store.credential_incarnation(OTHER).unwrap();
        let deletion_count = count(&store, "sync_deletion_memory");

        assert!(store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |_, _, _| true, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!((feedback(&store, A), feedback(&store, B)), before);
        assert_eq!(count(&store, "sync_deletion_memory"), deletion_count);
        assert!(matches!(store.get(ID), Err(StoreOpError::NotFound)));
        assert_eq!(store.credential_incarnation(OTHER).unwrap(), incarnation);
        payload(&store, OTHER, b"kept");
    }

    #[test]
    fn replace_note_stays_until_the_owner_stops_showing_the_named_version() {
        let (_root, store) = rig("sync-note-owner-version", 76);
        let note = make_replace_note(&store, A, X, ID);
        let ack = std::slice::from_ref(&note);
        receive_with_acks(&store, A, 2, &[credential(X, A, ID, 1, b"peer")], ack);
        receive_with_acks(&store, B, 1, &[], ack);
        assert!(!store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |_, _, _| true, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 1);

        receive_with_acks(&store, A, 3, &[credential(X, A, ID, 2, b"newer")], ack);
        assert!(store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |_, _, _| true, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        payload(&store, ID, b"newer");
    }

    #[test]
    fn replace_note_that_targets_a_removed_owner_is_never_pruned() {
        let (_root, store) = rig("sync-note-removed-owner", 77);
        ready(&store);
        let removed = make_replace_note(&store, A, X, ID);
        let current = make_replace_note(&store, B, Y, OTHER);
        receive_with_acks(&store, A, 2, &[], &[]);
        receive_with_acks(&store, B, 2, &[], &[removed, current]);
        let target = store
            .sync_removal_targets()
            .unwrap()
            .into_iter()
            .find(|t| t.fingerprint == A)
            .unwrap();
        assert!(store.confirm_sync_removal(HERE, &target, || true).unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 2);

        assert!(store
            .prepare_sync_publish(&NOTE_RECIPIENTS[1..], |_, _, _| true, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 1);
        assert_eq!(text(&store, "SELECT item_id FROM sync_replace_notes"), X);
    }

    #[test]
    fn replace_note_waits_for_a_newly_bound_recipient_without_a_list() {
        let (_root, store) = rig("sync-note-new-recipient", 78);
        let note = make_replace_note(&store, A, X, ID);
        let ack = std::slice::from_ref(&note);
        receive_with_acks(&store, A, 2, &[], ack);
        assert_eq!(count(&store, "sync_peers"), 1);
        assert!(!store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |fp, _, _| fp == A, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 1);

        receive_with_acks(&store, B, 1, &[], ack);
        assert!(store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |_, _, _| true, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 0);
    }

    #[test]
    fn replace_note_does_not_wait_for_an_unbound_recipient() {
        let (_root, store) = rig("sync-note-unbound-recipient", 79);
        let note = make_replace_note(&store, A, X, ID);
        receive_with_acks(&store, A, 2, &[], &[note]);
        receive_with_acks(&store, B, 1, &[], &[]);
        assert!(!store
            .prepare_sync_publish(&NOTE_RECIPIENTS, |_, _, _| true, || true)
            .unwrap());
        assert!(store
            .prepare_sync_publish(&NOTE_RECIPIENTS[..1], |fp, _, _| fp == A, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 0);
    }

    #[test]
    fn sync_resolve_keeps_peer_value_and_rolls_back_bad_picks_and_failed_audit() {
        use crate::store::sync_local::tests::stop_audit;
        let (_root, store) = rig("sync-resolve-peer", 73);
        for (writer, item, value, generation) in [(A, X, b"alpha", 1), (B, Y, b"bravo", 2)] {
            let list = list(generation, &[credential(item, writer, ID, 1, value)], &[]);
            assert_eq!(
                receive(&store, writer, generation, &list),
                SyncApplyOutcome::Applied
            );
        }
        let pick = |id: &str, keep: &str| SyncResolve {
            id: format!("credential:{id}"),
            keep: keep.into(),
            candidates: None,
        };
        let audit = store.read_audit(None).unwrap();
        for bad in [pick(OTHER, Y), pick(ID, Z)] {
            assert!(matches!(
                store.resolve_sync_candidate(&bad, "test"),
                Err(StoreOpError::NotFound)
            ));
        }
        stop_audit(&store, true);
        assert!(store.resolve_sync_candidate(&pick(ID, Y), "test").is_err());
        stop_audit(&store, false);
        assert!(store.read_audit(None).unwrap() == audit);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(count(&store, "sync_owned_items"), 0);
        payload(&store, ID, b"alpha");

        store.resolve_sync_candidate(&pick(ID, Y), "test").unwrap();
        payload(&store, ID, b"bravo");
        assert_eq!(count(&store, "sync_owned_items"), 1);
        assert_eq!(text(&store, "SELECT group_concat(item_id || ':' || version, ',') FROM (SELECT * FROM sync_replace_notes ORDER BY item_id)"), format!("{X}:1,{Y}:1"));
        assert!(store.sync_conflict_for("credential", ID).unwrap().is_none());
        assert!(matches!(
            store.resolve_sync_candidate(&pick(ID, X), "test"),
            Err(StoreOpError::NotFound)
        ));
    }

    #[test]
    fn sync_resolve_of_a_different_key_kind_publishes_a_new_history() {
        use crate::store::sync_local::tests::{item_meta, item_value};

        let (_root, store) = rig("sync-resolve-key-kind", 73);
        let current = credential(X, A, ID, 1, b"api fixture");
        let mut opaque = credential(Y, B, ID, 1, b"opaque fixture");
        opaque["value"]["kind"] = json!(CredentialKind::Opaque);
        assert_eq!(
            receive(&store, A, 1, &list(1, &[current], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            receive(&store, B, 1, &list(1, &[opaque], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(store.get(ID).unwrap().kind, CredentialKind::ApiKey);

        store
            .resolve_sync_candidate(
                &SyncResolve {
                    id: format!("credential:{ID}"),
                    keep: Y.into(),
                    candidates: None,
                },
                "test",
            )
            .unwrap();
        assert_eq!(store.get(ID).unwrap().kind, CredentialKind::Opaque);
        let name = SyncName::Credential(ID);
        assert!(
            item_value(&store, name).get("lineage").is_none(),
            "sync peers must see the new kind as a fresh history, not a continuation of an earlier item"
        );
        let (owned, _) = item_meta(&store, name).unwrap();
        assert_eq!(
            store
                .with_raw_conn(|conn| credential_backing(conn, ID))
                .unwrap(),
            Some((owned.clone(), owned))
        );
    }

    fn resolve_candidates(items: &[(&str, u64)]) -> Vec<SyncResolveCandidate> {
        let mut candidates: Vec<_> = items
            .iter()
            .map(|&(item_id, version)| SyncResolveCandidate {
                item_id: item_id.into(),
                version,
            })
            .collect();
        candidates.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
        candidates
    }

    #[test]
    fn key_take_back_refuses_a_second_sync_item_and_retires_only_its_owned_item() {
        let (_root, store) = rig("sync-chat-bot-take-back", 81);
        let id = "apikey:telegram-bot:work";
        let provider = crate::catalog::field_key_provider("telegram-bot").unwrap();
        let incarnation = store
            .store_field_key_audited(
                id,
                provider,
                b"fixture".to_vec(),
                false,
                None,
                "test",
                crate::admin_approval::ApprovalGuard::EXEMPT,
            )
            .unwrap();
        let own = text(&store, "SELECT item_id FROM sync_owned_items");
        let peer = list(1, &[credential(Y, A, id, 1, b"another fixture")], &[]);
        assert_eq!(receive(&store, A, 1, &peer), SyncApplyOutcome::Applied);
        assert_eq!(store.credential_incarnation(id).unwrap(), incarnation);
        assert_eq!(
            store
                .sync_items_for("credential", id)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        assert!(matches!(
            store.take_back_field_key(id, &incarnation, "test", || true),
            Err(StoreOpError::NotFound)
        ));
        assert_eq!(count(&store, "sync_retired_items"), 0);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(store.credential_incarnation(id).unwrap(), incarnation);

        // The same for an item of a newer vault that this one can't read.
        let mut newer = credential(Y, A, id, 2, b"another fixture");
        newer["value"]["newer_member"] = json!(true);
        let unread = list(2, &[newer], &[]);
        assert_eq!(receive(&store, A, 2, &unread), SyncApplyOutcome::Applied);
        assert!(matches!(
            store.take_back_field_key(id, &incarnation, "test", || true),
            Err(StoreOpError::NotFound)
        ));
        assert_eq!(store.credential_incarnation(id).unwrap(), incarnation);

        let no_peer = list(3, &[], &[]);
        assert_eq!(receive(&store, A, 3, &no_peer), SyncApplyOutcome::Applied);
        assert_eq!(
            store
                .sync_items_for("credential", id)
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO sync_live_peer_refs (domain, name, item_id, version, owner)
                     VALUES ('credential', ?1, ?2, 1, ?3)",
                    params![id, Y, A],
                )
            })
            .unwrap();
        store
            .take_back_field_key(id, &incarnation, "operator_app:alfonso-desktop", || true)
            .unwrap();
        assert!(store.get(id).is_err());
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(text(&store, "SELECT item_id FROM sync_retired_items"), own);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert!(store
            .read_audit(None)
            .unwrap()
            .iter()
            .any(|entry| entry.op == "remove"
                && entry.credential_id.as_deref() == Some(id)
                && entry.actor == "operator_app:alfonso-desktop"));
    }

    #[test]
    fn sync_resolve_changed_set_refuses_before_retiring_or_writing_notes() {
        let (_root, store) = rig("sync-resolve-changed-set", 81);
        store
            .create(ID, &crate::store::taxonomy_tests::api_record())
            .unwrap();
        let own = text(&store, "SELECT item_id FROM sync_owned_items");
        let ids = || {
            let mut ids: Vec<_> = store
                .sync_conflict_for("credential", ID)
                .unwrap()
                .unwrap()
                .candidates
                .into_iter()
                .map(|candidate| candidate.item_id)
                .collect();
            ids.sort_unstable();
            ids
        };
        let receive_copy = |writer, item, value| {
            let copy = list(1, &[credential(item, writer, ID, 1, value)], &[]);
            assert_eq!(receive(&store, writer, 1, &copy), SyncApplyOutcome::Applied);
        };
        receive_copy(A, Y, b"alpha");
        let shown = resolve_candidates(&[(&own, 1), (Y, 1)]);
        assert_eq!(
            ids(),
            shown
                .iter()
                .map(|candidate| candidate.item_id.clone())
                .collect::<Vec<_>>()
        );
        receive_copy(B, X, b"bravo");
        let mut all = vec![X.to_owned(), Y.to_owned(), own.clone()];
        all.sort_unstable();
        let audit = store.audit_tip().unwrap();

        let mut pick = SyncResolve {
            id: format!("credential:{ID}"),
            keep: Y.into(),
            candidates: None,
        };
        for expected in [shown, resolve_candidates(&[(&own, 1), (Y, 1), (Z, 1)])] {
            pick.candidates = Some(expected);
            assert!(matches!(
                store.resolve_sync_candidate(&pick, "test"),
                Err(StoreOpError::NotFound)
            ));
            assert_eq!(store.audit_tip().unwrap(), audit);
            assert_eq!(count(&store, "sync_retired_items"), 0);
            assert_eq!(count(&store, "sync_replace_notes"), 0);
            assert_eq!(text(&store, "SELECT item_id FROM sync_owned_items"), own);
            assert_eq!(ids(), all);
        }

        pick.candidates = Some(resolve_candidates(&[(&own, 1), (X, 1), (Y, 1)]));
        store.resolve_sync_candidate(&pick, "test").unwrap();
        payload(&store, ID, b"alpha");
        assert_eq!(count(&store, "sync_retired_items"), 1);
        assert_eq!(count(&store, "sync_replace_notes"), 2);
        assert!(store.sync_conflict_for("credential", ID).unwrap().is_none());
    }

    #[test]
    fn sync_resolve_in_place_edit_refuses_without_writes() {
        let (_root, store) = rig("sync-resolve-in-place-edit", 82);
        let receive_copy = |writer, item, version, value: &[u8]| {
            let copy = list(
                version,
                &[credential(item, writer, ID, version, value)],
                &[],
            );
            assert_eq!(
                receive(&store, writer, version, &copy),
                SyncApplyOutcome::Applied
            );
        };
        receive_copy(A, X, 1, b"first");
        receive_copy(B, Y, 1, b"other");
        let listed = || store.sync_conflict_for("credential", ID).unwrap().unwrap();
        let before_edit = listed();
        let mut pick = SyncResolve {
            id: format!("credential:{ID}"),
            keep: Y.into(),
            candidates: Some(resolve_candidates(&[(X, 1), (Y, 1)])),
        };
        receive_copy(B, Y, 2, b"edited");
        let mut expected = before_edit;
        expected.candidates[1].version = 2;
        assert_eq!(listed(), expected);
        let audit = store.audit_tip().unwrap();

        assert!(matches!(
            store.resolve_sync_candidate(&pick, "test"),
            Err(StoreOpError::NotFound)
        ));
        assert_eq!(store.audit_tip().unwrap(), audit);
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(count(&store, "sync_retired_items"), 0);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(listed(), expected);
        payload(&store, ID, b"first");

        pick.candidates = Some(resolve_candidates(&[(X, 1), (Y, 2)]));
        store.resolve_sync_candidate(&pick, "test").unwrap();
        payload(&store, ID, b"edited");
    }

    #[test]
    fn sync_resolve_raises_an_owned_pick_only_if_its_recovery_allows_it() {
        for (seed, recovering) in [(74, false), (75, true)] {
            let (_root, store) = rig("sync-resolve-owned", seed);
            store
                .create(ID, &crate::store::taxonomy_tests::api_record())
                .unwrap();
            let own = text(&store, "SELECT item_id FROM sync_owned_items");
            if recovering {
                store.sync_recovery_token(true).unwrap();
            }
            let list = list(1, &[credential(X, A, ID, 1, b"peer")], &[]);
            assert_eq!(receive(&store, A, 1, &list), SyncApplyOutcome::Applied);
            store
                .resolve_sync_candidate(
                    &SyncResolve {
                        id: format!("credential:{ID}"),
                        keep: own.clone(),
                        candidates: None,
                    },
                    "test",
                )
                .unwrap();
            let kept = text(&store, "SELECT item_id FROM sync_owned_items");
            assert_eq!(kept != own, recovering);
            assert_eq!(
                text(&store, "SELECT CAST(version AS TEXT) FROM sync_owned_items"),
                if recovering { "1" } else { "2" }
            );
            assert_eq!(text(&store, "SELECT item_id FROM sync_replace_notes"), X);
            payload(&store, ID, b"key");
        }
    }

    #[test]
    fn sync_status_reads_unbound_writer_and_clears_only_the_qualifying_conditions() {
        let (root, store) = rig("sync-status", 76);
        let initial = list(1, &[credential(X, A, ID, 1, b"not-status-output")], &[]);
        assert_eq!(receive(&store, A, 1, &initial), SyncApplyOutcome::Applied);
        store
            .record_sync_status_bindings(vec![(A.into(), "pair".into(), A.into())], || true)
            .unwrap();
        let status = || SyncStatus::read(&root.join("store.db"), &store.key).unwrap();
        assert_eq!(status().peers[0].bound, Some(true));
        let invalid = json!({"kind":"list"});
        assert!(matches!(
            receive(&store, A, 2, &invalid),
            SyncApplyOutcome::Rejected(_)
        ));
        store
            .record_sync_status_bindings(Vec::new(), || true)
            .unwrap();
        store
            .fenced_write(|tx| {
                set_active_once(tx, A, "pair", SYNC_HANDOVER_UNAVAILABLE)?;
                Ok(())
            })
            .unwrap();
        let report = status();
        assert_eq!(report.health, "sync_degraded");
        assert!(store.sync_degraded().unwrap());
        let writer = &report.peers[0];
        assert_eq!(writer.bound, Some(false));
        assert_eq!(writer.last_read.as_deref(), Some("2"));
        assert_eq!(writer.last_applied.as_deref(), Some("1"));
        assert_eq!(writer.retained_items, Some(1));
        assert_eq!(writer.retained_notes, Some(0));
        let json = serde_json::to_string(&report).unwrap();
        assert!(
            !json.contains("not-status-output")
                && !json.contains(&STANDARD.encode(b"not-status-output"))
        );
        let repaired = list(3, &[], &[]);
        assert_eq!(receive(&store, A, 3, &repaired), SyncApplyOutcome::Applied);
        assert_eq!(status().peers[0].conditions, [SYNC_HANDOVER_UNAVAILABLE]);
        assert!(store
            .clear_sync_condition(A, "list_rejected", "test")
            .is_err());
        assert!(store
            .clear_sync_condition(A, SYNC_HANDOVER_UNAVAILABLE, "test")
            .unwrap());
        assert!(!store.sync_degraded().unwrap());
        let report = status();
        assert_eq!(report.health, "ok");
        assert_eq!(report.peers[0].refusal_counts["list_rejected"], 1);
        assert_eq!(report.peers[0].refusal_counts[SYNC_HANDOVER_UNAVAILABLE], 1);
    }

    #[test]
    fn generation_boundary_feedback_floor_accepts_wire_maximum_but_refuses_the_next() {
        let (_root, store) = rig("sync-feedback-generation-boundary", 61);
        for (generation, floor) in [
            (1, i64::MAX as u64 - 1),
            (2, i64::MAX as u64),
            (3, i64::MAX as u64 + 1),
        ] {
            let mut plain = list(generation, &[], &[]);
            plain["for_you"]["floor"] = json!(floor.to_string());
            let ctx = SyncReadContext {
                fingerprint: A,
                stream_key: "pair",
                writer_box: A,
                own_box: HERE,
                generation,
            };
            let facts = store
                .sync_restore_feedback_from_verified_list(
                    &ctx,
                    &serde_json::to_vec(&plain).unwrap(),
                )
                .unwrap();
            if generation < 3 {
                assert_eq!(facts.unwrap().floor(), floor);
                assert_eq!(
                    receive(&store, A, generation, &plain),
                    SyncApplyOutcome::Applied
                );
            } else {
                assert!(facts.is_none());
                assert_eq!(
                    receive(&store, A, generation, &plain),
                    SyncApplyOutcome::Rejected(SyncRejection::InvalidList)
                );
                assert_eq!(feedback(&store, A)["floor"], "2");
            }
        }
    }

    fn ready(store: &EncryptedStore) {
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(
                    tx,
                    crate::federation::MEMBER_MAPPING_SETTING,
                    "true",
                )?;
                let token = recovery_id_tx(tx)?.unwrap();
                end_sync_recovery_tx(tx, &token)?;
                Ok(())
            })
            .unwrap();
    }

    fn current_receive(
        store: &EncryptedStore,
        stream: &str,
        generation: u64,
        list: &Value,
    ) -> Result<Option<SyncApplyOutcome>, StoreOpError> {
        store.apply_current_sync_list(
            &SyncReadContext {
                fingerprint: A,
                stream_key: stream,
                writer_box: A,
                own_box: HERE,
                generation,
            },
            &serde_json::to_vec(list).unwrap(),
            || true,
        )
    }

    #[test]
    fn new_abandon_hands_over_in_one_transaction_and_replay_memory_is_per_stream() {
        let (_root, store) = rig("sync-abandon-handover", 61);
        ready(&store);
        store
            .create(
                ID,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "fixture",
                    b"equal".to_vec(),
                    None,
                ),
            )
            .unwrap();
        let original = item_meta(&store, SyncName::Credential(ID)).unwrap();
        let retained = list(
            1,
            &[
                credential(X, A, ID, 2, b"equal"),
                credential(Y, A, OTHER, 3, b"copy"),
            ],
            &[],
        );
        assert_eq!(
            current_receive(&store, "pair", 1, &retained).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        let mut next = list(2, &[credential(Z, A, "apikey:new", 1, b"new")], &[]);
        next["abandon_id"] = json!(B);
        // The reader can skip the empty revision: hand-over uses its retained
        // list, not the contents of the new abandonment revision.
        crate::store::sync_local::tests::stop_audit(&store, true);
        assert!(current_receive(&store, "pair", 2, &next).is_err());
        assert_eq!(count(&store, "sync_peer_abandons"), 0);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(count(&store, "sync_owned_items"), 1);
        assert_eq!(feedback(&store, A)["floor"], "1");
        crate::store::sync_local::tests::stop_audit(&store, false);

        assert_eq!(
            current_receive(&store, "pair", 2, &next).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        assert_eq!(
            item_meta(&store, SyncName::Credential(ID)).unwrap(),
            original
        );
        assert_eq!(count(&store, "sync_owned_items"), 2);
        assert_eq!(count(&store, "sync_replace_notes"), 2);
        assert_eq!(
            text(
                &store,
                "SELECT from_item_id FROM sync_owned_items WHERE from_item_id IS NOT NULL"
            ),
            Y
        );
        assert_eq!(text(&store, "SELECT from_owner || ':' || from_version FROM sync_owned_items WHERE from_item_id IS NOT NULL"), format!("{A}:3"));
        payload(&store, OTHER, b"copy");

        let mut replay_id = list(3, &[], &[]);
        replay_id["abandon_id"] = json!(B);
        assert_eq!(
            current_receive(&store, "pair", 3, &replay_id).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        assert_eq!(count(&store, "sync_owned_items"), 2);
        assert_eq!(count(&store, "sync_peer_abandons"), 1);
        assert_eq!(
            text(
                &store,
                "SELECT cause FROM sync_deletion_memory WHERE version = 3"
            ),
            "handover"
        );
        assert_eq!(
            text(
                &store,
                "SELECT cause FROM sync_deletion_memory WHERE version = 1"
            ),
            "omission"
        );
        replay_id["generation"] = json!("1");
        assert_eq!(
            current_receive(&store, "new-key", 1, &replay_id).unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        assert_eq!(count(&store, "sync_peer_abandons"), 2);
    }

    #[test]
    fn stale_handover_notes_follow_source_not_copy_version() {
        for case in [
            "held-above",
            "copy-above",
            "handover-above",
            "ordinary-equal",
            "handover-equal",
        ] {
            let (_root, store) = rig(&format!("sync-stale-{case}"), 61);
            let mut older = credential(Y, B, ID, 1, b"earlier copy");
            older["from"] = json!({"owner":A,"item_id":X,"version":2});
            let mut items = vec![];
            let mut notes = vec![];
            match case {
                "held-above" => items.push(credential(X, A, ID, 3, b"newer source")),
                "copy-above" => {
                    let mut newer = credential(Z, A, ID, 1, b"newer copy");
                    newer["from"] = json!({"owner":A,"item_id":X,"version":3});
                    items.push(newer);
                }
                _ => notes.push(json!({"owner":A,"item_id":X,
                    "version":if case == "handover-above" {3} else {2}, "handover":case != "ordinary-equal"})),
            }
            assert_eq!(
                receive(&store, A, 1, &list(1, &items, &notes)),
                SyncApplyOutcome::Applied
            );
            assert_eq!(
                receive(&store, B, 1, &list(1, &[older], &[])),
                SyncApplyOutcome::Applied
            );
            assert_eq!(
                count(&store, "sync_replace_notes"),
                i64::from(case != "handover-equal"),
                "{case}"
            );
            if case != "handover-equal" {
                assert_eq!(text(&store, "SELECT item_id FROM sync_replace_notes"), Y);
            } else {
                payload(&store, ID, b"earlier copy");
            }
        }
    }

    #[test]
    fn confirmed_removal_keeps_unreadable_retained_rows_and_reports_the_writer() {
        let (_root, store) = rig("sync-removal-unreadable", 61);
        ready(&store);
        assert_eq!(
            current_receive(
                &store,
                "pair",
                1,
                &list(
                    1,
                    &[
                        credential(X, A, ID, 1, b"retained"),
                        credential(Y, A, OTHER, 1, b"untouched"),
                    ],
                    &[]
                )
            )
            .unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        payload(&store, OTHER, b"untouched");
        store
            .fenced_write(|tx| tx.execute("UPDATE sync_retained_lists SET corrupt = 1", []))
            .unwrap();
        let targets = store.sync_removal_targets().unwrap();
        assert_eq!(targets.len(), 1);
        assert!(store
            .confirm_sync_removal(HERE, &targets[0], || true)
            .unwrap());
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(count(&store, "sync_owned_items"), 0);
        payload(&store, OTHER, b"untouched");

        assert_eq!(
            receive(
                &store,
                B,
                1,
                &list(1, &[credential(Z, B, ID, 1, b"other writer")], &[])
            ),
            SyncApplyOutcome::Applied
        );
        payload(&store, ID, b"other writer");
        payload(&store, OTHER, b"untouched");
        assert_eq!(text(&store, "SELECT group_concat(reason, ',') FROM (SELECT reason FROM sync_conditions WHERE active = 1 AND stream_key = 'pair' ORDER BY reason)"), "handover_unavailable,retained_unreadable");
    }

    #[test]
    fn whole_list_rejections_preserve_versions_and_refuse_rewritten_key_history() {
        let (_root, store) = rig("sync-list-rejections", 61);
        let mut item = credential(X, A, ID, 2, b"original");
        item["value"]["lineage"] = json!("44444444444444444444444444444444");
        let omitted = credential(Y, A, OTHER, 4, b"second");
        assert_eq!(
            receive(
                &store,
                A,
                1,
                &list(1, &[item.clone(), omitted.clone()], &[])
            ),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            receive(&store, A, 2, &list(2, std::slice::from_ref(&item), &[])),
            SyncApplyOutcome::Applied
        );
        let mut malformed = credential(Z, A, OTHER, 1, b"ignored");
        malformed["created_at_ms"] = json!("10");
        let foreign = credential(Z, B, OTHER, 1, b"ignored");
        let prefix = credential(X, A, ID, 3, b"must not apply");
        let mut unrelated_feedback = list(3, std::slice::from_ref(&prefix), &[]);
        unrelated_feedback["for_you"]["held"] = json!([{"item_id":Y,"version":1}]);
        for invalid in [
            list(3, &[prefix.clone(), malformed], &[]),
            list(3, &[prefix, foreign], &[]),
            unrelated_feedback,
        ] {
            assert_eq!(
                receive(&store, A, 3, &invalid),
                SyncApplyOutcome::Rejected(SyncRejection::InvalidList)
            );
        }
        assert_eq!(
            receive(
                &store,
                B,
                1,
                &list(1, &[credential(X, B, ID, 2, b"original")], &[])
            ),
            SyncApplyOutcome::Rejected(SyncRejection::InvalidList)
        );
        for (generation, reverted) in [
            (4, credential(X, A, ID, 1, b"original")),
            (5, credential(X, A, ID, 2, b"not original")),
        ] {
            assert_eq!(
                receive(
                    &store,
                    A,
                    generation,
                    &list(generation, &[reverted, omitted.clone()], &[])
                ),
                SyncApplyOutcome::Rejected(SyncRejection::HistoryRegressed)
            );
            assert_eq!(
                feedback(&store, A)["regressed"],
                json!([
                    {"item_id":X,"version":2,"kind":"held"}, {"item_id":Y,"version":4,"kind":"deleted"}
                ])
            );
        }
        let mut rewritten_history = item;
        rewritten_history["value"]["lineage"] = json!("55555555555555555555555555555555");
        assert_eq!(
            receive(&store, A, 6, &list(6, &[rewritten_history], &[])),
            SyncApplyOutcome::Rejected(SyncRejection::HistoryRegressed),
            "a peer must not silently change a retained key's history at the same version"
        );
        assert_eq!(
            receive(&store, A, 2, &list(2, &[], &[])),
            SyncApplyOutcome::Replay
        );
        assert_eq!(feedback(&store, A)["floor"], "2");
        assert_eq!(feedback(&store, B)["floor"], "0");
        assert_eq!(count(&store, "sync_item_writers"), 2);
        payload(&store, ID, b"original");
        assert!(matches!(store.get(OTHER), Err(StoreOpError::NotFound)));
    }

    #[test]
    fn new_abandon_waits_without_consuming_the_retained_list_or_floor() {
        let (_root, store) = rig("sync-pending-abandon", 62);
        assert_eq!(
            receive(
                &store,
                A,
                1,
                &list(1, &[credential(X, A, ID, 1, b"kept")], &[])
            ),
            SyncApplyOutcome::Applied
        );
        let mut abandon = list(2, &[], &[json!({"owner": B, "item_id": Y, "version": 2})]);
        abandon["abandon_id"] = json!(Z);
        assert_eq!(
            receive(&store, A, 2, &abandon),
            SyncApplyOutcome::HandOverPending
        );
        assert_eq!(count(&store, "sync_peer_abandons"), 0);
        assert_eq!(count(&store, "sync_deletion_memory"), 0);
        assert_eq!(count(&store, "sync_conditions"), 0);
        assert_eq!(feedback(&store, A)["floor"], "1");
        assert_eq!(
            feedback(&store, A)["held"],
            json!([{"item_id":X,"version":1}])
        );
        payload(&store, ID, b"kept");
        assert_eq!(
            receive(
                &store,
                A,
                3,
                &list(3, &[credential(X, A, ID, 2, b"ordinary")], &[])
            ),
            SyncApplyOutcome::Applied
        );
        assert_eq!(feedback(&store, A)["floor"], "3");
        payload(&store, ID, b"ordinary");
    }

    #[test]
    fn unseen_note_is_acknowledged_and_delayed_list_cannot_revive_its_target() {
        let (_root, store) = rig("sync-notes-before-items", 63);
        let note = json!({"owner":A,"item_id":X,"version":2,"handover":true});
        assert_eq!(
            receive(&store, B, 1, &list(1, &[], std::slice::from_ref(&note))),
            SyncApplyOutcome::Applied
        );
        assert_eq!(feedback(&store, B)["notes_done"], json!([note]));
        assert_eq!(
            text(&store, "SELECT cause FROM sync_deletion_memory"),
            "handover"
        );
        assert_eq!(
            receive(&store, B, 2, &list(2, &[], &[])),
            SyncApplyOutcome::Applied
        );
        for version in [1, 2] {
            assert_eq!(
                receive(
                    &store,
                    A,
                    version,
                    &list(version, &[credential(X, A, ID, version, b"hidden")], &[])
                ),
                SyncApplyOutcome::Applied
            );
            assert!(matches!(store.get(ID), Err(StoreOpError::NotFound)));
        }
        assert_eq!(
            receive(
                &store,
                A,
                3,
                &list(3, &[credential(X, A, ID, 3, b"concurrent")], &[])
            ),
            SyncApplyOutcome::Applied
        );
        payload(&store, ID, b"concurrent");
        assert_eq!(
            receive(&store, A, 4, &list(4, &[], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            text(
                &store,
                "SELECT cause FROM sync_deletion_memory WHERE version = 3"
            ),
            "omission"
        );
        assert!(matches!(store.get(ID), Err(StoreOpError::NotFound)));
    }

    #[test]
    fn equal_groups_wait_for_the_latest_verified_ack_and_list_only_metadata_for_duplicates() {
        let (_root, store) = rig("sync-equal-groups", 64);
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "local", b"same".to_vec(), None);
        store.create(ID, &record).unwrap();
        let (local, version) = item_meta(&store, SyncName::Credential(ID)).unwrap();
        assert!(is_lower_hex_16_bytes(&local));
        let incumbent = store.credential_incarnation(ID).unwrap();
        let mut earlier = credential(X, A, ID, 1, b"same");
        earlier["value"]["label"] = json!("earlier");
        let message = |generation, held: bool| {
            let mut value = list(generation, std::slice::from_ref(&earlier), &[]);
            if held {
                value["for_you"]["held"] = json!([{"item_id":local,"version":version}]);
            }
            value
        };
        let current_peer = |f: &str, p: &str, b: &str| (f, p, b) == (A, "pair", A);
        assert_eq!(
            receive(&store, A, 1, &message(1, false)),
            SyncApplyOutcome::Applied
        );
        assert!(!store
            .prepare_sync_publish(&[], current_peer, || true)
            .unwrap());
        assert_eq!(
            text(&store, "SELECT label FROM sync_credential_labels"),
            "earlier"
        );
        assert_eq!(store.credential_incarnation(ID).unwrap(), incumbent);
        assert_eq!(
            receive(&store, A, 2, &message(2, true)),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            receive(&store, A, 3, &message(3, false)),
            SyncApplyOutcome::Applied
        );
        assert!(!store
            .prepare_sync_publish(&[], current_peer, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_owned_items"), 1);
        assert_eq!(
            receive(&store, A, 4, &message(4, true)),
            SyncApplyOutcome::Applied
        );
        assert!(!store
            .prepare_sync_publish(&[], |_, _, _| false, || true)
            .unwrap());
        assert!(store
            .prepare_sync_publish(&[], current_peer, || true)
            .unwrap());
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(
            text(&store, "SELECT item_id FROM sync_retired_items"),
            local
        );
        assert!(store.sync_conflict_for("credential", ID).unwrap().is_none());
        assert_eq!(
            receive(
                &store,
                B,
                1,
                &list(1, &[credential(Y, B, ID, 1, b"other")], &[])
            ),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            serde_json::to_value(store.sync_conflict_for("credential", ID).unwrap().unwrap())
                .unwrap(),
            json!({"candidates":[
                {"item_id": X,"version":1,"owner": A,"created_at_ms": 10,"in_use": true},
                {"item_id": Y,"version":1,"owner": B,"created_at_ms": 10}
            ]})
        );
        payload(&store, ID, b"same");
    }

    #[test]
    fn secret_replacements_clear_grants_and_approve_requests_but_retain_delete_requests() {
        let (_root, store) = rig("sync-secret-row-effects", 65);
        let incarnation = || {
            text(
                &store,
                "SELECT incarnation FROM agent_secrets WHERE name = 'demo'",
            )
        };
        let seed_grant_and_pending = |incarnation: &str| {
            store.fenced_write(|tx| {
                tx.execute("INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
                   scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256)
                   VALUES ('grant', 'demo', ?1, 'owner', 'head', 'ref', 'scope', 'once', 0, 0, 'hash')", [incarnation])?;
                tx.execute("INSERT INTO secret_pending_requests (request_id, request_kind, secret_name, incarnation,
                   member_id, statement_bytes, statement_sha256, request_expires_at_ms)
                    VALUES (?1, 'delete', 'demo', ?2, 'member', x'00', 'hash', ?3),
                          ('approve', 'approve', 'demo', ?2, 'member', x'00', 'hash', ?3)",
                    params![format!("delete-{incarnation}"), incarnation, i64::MAX])?;
                Ok(())
            }).unwrap();
        };
        assert_eq!(
            receive(&store, B, 1, &list(1, &[secret(B, 1, "", b"same")], &[])),
            SyncApplyOutcome::Applied
        );
        let first = incarnation();
        seed_grant_and_pending(&first);
        assert_eq!(
            receive(&store, A, 1, &list(1, &[secret(A, 1, "", b"same")], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(text(&store, "SELECT item_id FROM sync_name_backing"), X);
        assert_eq!(incarnation(), first);
        assert_eq!(count(&store, "secret_grants"), 1);
        assert_eq!(count(&store, "secret_pending_requests"), 2);
        let mut retained = 0;
        for (generation, prefix, material) in [
            (2, "/scope", b"same".as_slice()),
            (3, "/scope", b"new".as_slice()),
        ] {
            let prior = incarnation();
            assert_eq!(
                receive(
                    &store,
                    A,
                    generation,
                    &list(generation, &[secret(A, generation, prefix, material)], &[])
                ),
                SyncApplyOutcome::Applied
            );
            let next = incarnation();
            assert_ne!(next, prior);
            assert_eq!(count(&store, "secret_grants"), 0);
            retained += 1;
            assert_eq!(count(&store, "secret_pending_requests"), retained);
            let (kind, old_incarnation): (String, String) = store
                .store
                .with_read(|conn| {
                    conn.query_row(
                "SELECT request_kind, incarnation FROM secret_pending_requests WHERE request_id=?1",
                [format!("delete-{prior}")], |row| Ok((row.get(0)?, row.get(1)?)),
            )
                })
                .unwrap();
            assert_eq!(
                (kind.as_str(), old_incarnation.as_str()),
                ("delete", prior.as_str())
            );
            seed_grant_and_pending(&next);
        }
        assert_eq!(
            receive(&store, B, 2, &list(2, &[], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            receive(&store, A, 4, &list(4, &[], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(count(&store, "agent_secrets"), 0);
        assert_eq!(count(&store, "secret_grants"), 0);
        assert_eq!(count(&store, "secret_pending_requests"), 3);
    }

    #[test]
    fn sync_secret_replacement_and_disappearance_clear_program_places() {
        use crate::store::secret_program_places::{SecretProgramFile, SecretProgramPlaceOwner};

        let (root, store) = rig("sync-secret-program-places", 65);
        let incarnation = || {
            text(
                &store,
                "SELECT incarnation FROM agent_secrets WHERE name='demo'",
            )
        };
        let sync =
            |version, items: &[Value]| receive(&store, A, version, &list(version, items, &[]));
        let add_place = |incarnation| {
            store
                .add_secret_program_place(
                    SecretProgramPlaceOwner {
                        machine_id: Some(HERE),
                        name: "demo",
                        incarnation,
                    },
                    root.join("chosen").to_str().unwrap(),
                    &SecretProgramFile {
                        file: root.join("resolved").to_str().unwrap().into(),
                        size: 37,
                        sha256: "1a".repeat(32),
                    },
                    1,
                )
                .unwrap();
        };

        assert_eq!(
            sync(1, &[secret(A, 1, "/first", b"first")]),
            SyncApplyOutcome::Applied
        );
        let original = incarnation();
        add_place(&original);
        assert_eq!(count(&store, "secret_program_places"), 1);

        assert_eq!(
            sync(2, &[secret(A, 2, "/first", b"first")]),
            SyncApplyOutcome::Applied
        );
        assert_eq!(incarnation(), original);
        assert_eq!(count(&store, "secret_program_places"), 1);

        assert_eq!(
            sync(3, &[secret(A, 3, "/second", b"second")]),
            SyncApplyOutcome::Applied
        );
        let replacement = incarnation();
        assert_ne!(replacement, original);
        assert_eq!(count(&store, "secret_program_places"), 0);

        add_place(&replacement);
        assert_eq!(count(&store, "secret_program_places"), 1);
        assert_eq!(sync(4, &[]), SyncApplyOutcome::Applied);
        assert_eq!(count(&store, "agent_secrets"), 0);
        assert_eq!(count(&store, "secret_program_places"), 0);
    }

    #[test]
    fn sync_secret_scope_revert_does_not_restore_fleet_local_grants() {
        let (_root, store) = rig("sync-fleet-local-grants", 65);
        let sync = |version, prefix| {
            receive(
                &store,
                A,
                version,
                &list(version, &[secret(A, version, prefix, b"same")], &[]),
            )
        };
        assert_eq!(sync(1, "/scope"), SyncApplyOutcome::Applied);
        store.fenced_write(|tx| tx.execute_batch(
            "UPDATE secret_permission_state SET mode='fleet';
             INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,
                 coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,session_epoch,settlement_destination)
             SELECT 'session',name,incarnation,'owner','head','ref','scope','session',900,1,'env',1,'destination'
               FROM agent_secrets WHERE name='demo'
             UNION ALL
             SELECT 'once',name,incarnation,'owner','head','ref','scope','once',900,1,'env',NULL,'destination'
               FROM agent_secrets WHERE name='demo';",
        )).unwrap();
        assert_eq!(count(&store, "secret_grants"), 2);
        assert_eq!(sync(2, "/other"), SyncApplyOutcome::Applied);
        assert_eq!(count(&store, "secret_grants"), 0);
        assert_eq!(sync(3, "/scope"), SyncApplyOutcome::Applied);
        assert_eq!(
            text(
                &store,
                "SELECT path_prefix FROM agent_secrets WHERE name='demo'"
            ),
            "/scope"
        );
        assert_eq!(count(&store, "secret_grants"), 0);
    }

    #[test]
    fn credential_replaces_in_place_but_kind_change_and_removal_clear_handles() {
        let (_root, store) = rig("sync-credential-row-effects", 66);
        let mut first = credential(X, A, ID, 1, b"first");
        first["value"]["expires_at_ms"] = json!(1700000000000_i64);
        assert_eq!(
            receive(&store, A, 1, &list(1, &[first], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            text(&store, "SELECT created_by FROM credentials"),
            format!("sync:{A}")
        );
        assert_eq!(store.get(ID).unwrap().source, "sync");
        let incarnation = store.credential_incarnation(ID).unwrap();
        // Static keys have an envelope expiry, not a projected token end. A
        // pre-existing stale projection must be cleared on replacement.
        store.fenced_write(|tx| tx.execute(
            "INSERT INTO credential_token_ends (credential_id, incarnation, record_version, ends_at_ms)
             SELECT credential_id, incarnation, record_version, 42 FROM credentials WHERE credential_id = ?1", [ID],
        )).unwrap();
        store
            .put_handle_hash("deadbeef", ID, AuditCtx::vault(AuditOp::MintHandle))
            .unwrap();
        let mut changed = credential(X, A, ID, 2, b"changed");
        changed["value"]["expires_at_ms"] = json!(1800000000000_i64);
        assert_eq!(
            receive(&store, A, 2, &list(2, &[changed], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(count(&store, "handles"), 1);
        assert_eq!(store.credential_incarnation(ID).unwrap(), incarnation);
        assert_eq!(store.get(ID).unwrap().expires_at_ms, Some(1800000000000));
        assert_eq!(count(&store, "credential_token_ends"), 0);
        let mut new_kind = credential(Y, A, ID, 1, b"new kind");
        new_kind["value"]["kind"] = json!("opaque");
        assert_eq!(
            receive(&store, A, 3, &list(3, &[new_kind], &[])),
            SyncApplyOutcome::Applied
        );
        assert_ne!(store.credential_incarnation(ID).unwrap(), incarnation);
        assert_eq!(count(&store, "handles"), 0);
        assert_eq!(count(&store, "credential_token_ends"), 0);
        store
            .put_handle_hash("feedface", ID, AuditCtx::vault(AuditOp::MintHandle))
            .unwrap();
        assert_eq!(
            receive(&store, A, 4, &list(4, &[], &[])),
            SyncApplyOutcome::Applied
        );
        assert_eq!(count(&store, "handles"), 0);
        assert!(matches!(store.get(ID), Err(StoreOpError::NotFound)));
    }

    #[test]
    fn removing_an_ineligible_collision_materializes_the_waiting_item() {
        let (_root, store) = rig("sync-collision", 67);
        let oauth = VaultRecord::new_oauth(
            "local",
            "stub",
            crate::oauth::OAuthCredential {
                access_token: "local access".to_owned().into(),
                refresh_token: "local refresh".to_owned().into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            },
            vec![],
        );
        store.create(ID, &oauth).unwrap();
        assert_eq!(
            receive(
                &store,
                A,
                1,
                &list(1, &[credential(X, A, ID, 1, b"peer")], &[])
            ),
            SyncApplyOutcome::Applied
        );
        assert_eq!(store.get(ID).unwrap().kind, CredentialKind::Oauth);
        assert_eq!(
            text(
                &store,
                "SELECT reason FROM sync_conditions WHERE active = 1"
            ),
            "ineligible_collision"
        );
        store
            .remove_audited(ID, AuditCtx::vault(AuditOp::Remove))
            .unwrap();
        payload(&store, ID, b"peer");
        assert_eq!(text(&store, "SELECT CAST(active AS TEXT) FROM sync_conditions WHERE reason = 'ineligible_collision'"), "0");
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
    }

    #[test]
    fn a_failure_after_the_first_effect_rolls_back_rows_notes_audit_and_floor() {
        let (_root, store) = rig("sync-apply-rollback", 68);
        let note = json!({"owner":B,"item_id":Z,"version":1});
        let change = list(
            1,
            &[
                credential(X, A, ID, 1, b"first"),
                credential(Y, A, OTHER, 1, b"second"),
            ],
            &[note],
        );
        store.fenced_write(|tx| tx.execute_batch(
            "CREATE TRIGGER stop_second_sync_row BEFORE INSERT ON credentials WHEN NEW.credential_id = 'apikey:other'
             BEGIN SELECT RAISE(ABORT, 'stop second sync row'); END;",
        )).unwrap();
        let audit = count(&store, "audit_log");
        assert!(receive_as(&store, A, A, "pair", 1, &change).is_err());
        for table in [
            "credentials",
            "sync_retained_lists",
            "sync_item_writers",
            "sync_deletion_memory",
            "sync_name_backing",
            "sync_live_peer_refs",
            "sync_peers",
        ] {
            assert_eq!(count(&store, table), 0, "{table}");
        }
        assert_eq!(count(&store, "audit_log"), audit);
        store
            .fenced_write(|tx| tx.execute_batch("DROP TRIGGER stop_second_sync_row"))
            .unwrap();
        assert_eq!(receive(&store, A, 1, &change), SyncApplyOutcome::Applied);
        assert_eq!(receive(&store, A, 1, &change), SyncApplyOutcome::Replay);
        assert_eq!(count(&store, "credentials"), 2);
        assert_eq!(count(&store, "audit_log"), audit + 2);
        assert_eq!(
            text(&store, "SELECT cause FROM sync_deletion_memory"),
            "note"
        );
    }

    #[test]
    fn key_change_and_move_keep_history_and_unreadable_stream_can_repair_at_same_version() {
        let (_root, store) = rig("sync-repair-stream", 69);
        let item = credential(X, A, ID, 2, b"first");
        assert_eq!(
            receive(&store, A, 10, &list(10, &[item], &[])),
            SyncApplyOutcome::Applied
        );
        let incarnation = store.credential_incarnation(ID).unwrap();
        let mut moved = credential(X, B, ID, 2, b"first");
        moved["value"]["audit_each_signature"] = json!(false);
        assert_eq!(
            receive_as(&store, B, A, "changed-key", 1, &list(1, &[moved], &[])).unwrap(),
            SyncApplyOutcome::Applied
        );
        assert_eq!(store.credential_incarnation(ID).unwrap(), incarnation);
        assert_eq!(store.get(ID).unwrap().record_version, 1);
        assert_eq!(count(&store, "sync_retained_lists"), 1);
        store
            .fenced_write(|tx| tx.execute_batch("UPDATE sync_retained_lists SET corrupt = 1"))
            .unwrap();
        assert_eq!(
            receive_as(
                &store,
                B,
                A,
                "changed-key",
                2,
                &list(2, &[credential(X, B, ID, 1, b"before")], &[])
            )
            .unwrap(),
            SyncApplyOutcome::Rejected(SyncRejection::HistoryRegressed)
        );
        assert_eq!(
            receive_as(
                &store,
                B,
                A,
                "changed-key",
                3,
                &list(3, &[credential(X, B, ID, 2, b"first")], &[])
            )
            .unwrap(),
            SyncApplyOutcome::Applied
        );
        assert_eq!(text(&store, "SELECT reason FROM sync_conditions WHERE count = 1 AND last_at_ms > 0 AND active = 0"), "retained_repaired");
        assert_eq!(store.get(ID).unwrap().record_version, 1);
    }
}
