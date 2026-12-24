//! Reads an approval text completely and writes the question a person answers before the
//! vault signs it.
//!
//! The caller claims nothing: everything in the question comes from the signed bytes and
//! from the documents whose digests they hold. A statement is accepted only if the vault's
//! own encoder writes the same bytes from what was read, so an unknown version or member is
//! refused instead of being signed unseen. The only words from elsewhere are the names of a
//! Fonso and a bot, which stand beside or for an id that the text itself holds.

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use cingulate_grant::{
    Decision, GrantPayload, Holder, RecordFacts, Resource, ResourceKind, Row, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use cortexkit_fleet_records::{list_signing_input, signing_input, Computers, Record, Signer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::{
    agent_policy::github_vocabulary::{GithubActionSupport, DEFAULT_GITHUB_VOCABULARY},
    agent_secret::{
        self, ApprovalEnvelope, AskingScope, FlowCredentialSelector, FlowIdentity, LocalUse,
        SecretScope, SecretSender, SecretUse, UseTarget, MAX_SECRET_JSON_INTEGER,
        SECRET_ISSUE_SKEW_LIMIT_MS,
    },
    federation::{valid_member_id, MEMBER_ID_PREFIX, SELF_MEMBER_SETTING},
    gh_manifest::{
        ManifestBindingEnvelope, ManifestBindingStatement, MANIFEST_BINDING_STATEMENT_V1,
    },
    recovery::passkey_phone,
    store::{
        access_approval::parse_desktop_access_envelope,
        access_request::AccessStatement,
        federation_store, sha256_hex_of_bytes,
        store_agent_secrets::{
            desktop::{clean_label, MAX_OPERATOR_SUMMARY_SCALARS},
            fonso_label::named_fonso,
        },
        valid_sync_items, EncryptedStore, StoreOpError, SyncResolveCandidate,
    },
    valid_ulid,
};

/// A text the vault doesn't sign: an unknown kind, a digest or fingerprint that doesn't
/// match, or something in it that the vault can't read or can't show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextNotSignable {
    /// The part at fault, if it is one particular part of a card.
    pub part: Option<FaultyPart>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultyPart {
    /// The position of a permission record or its payload.
    Record(usize),
    Envelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Unreadable;

type Read<T> = Result<T, Unreadable>;

impl From<Unreadable> for TextNotSignable {
    fn from(_: Unreadable) -> Self {
        Self::default()
    }
}

impl Unreadable {
    fn at(self, part: FaultyPart) -> TextNotSignable {
        TextNotSignable { part: Some(part) }
    }
}

fn need(ok: bool) -> Read<()> {
    ok.then_some(()).ok_or(Unreadable)
}

/// How many records, and the envelope with them, one signature can cover.
pub const MAX_CARD_DIGESTS: usize = 32;

/// The text to sign, and the documents that it names only by digest.
#[derive(Clone, Default)]
pub struct ApprovalText {
    pub input: Vec<u8>,
    /// The records of a card in its order, or the statements of an envelope.
    pub statements: Vec<Vec<u8>>,
    /// One grant payload for each permission record; absent for an envelope.
    pub payloads: Option<Vec<Vec<u8>>>,
    /// Signed together with the records of the same card.
    pub envelope: Option<CardEnvelope>,
    /// The statement by which this key approves the vault's second key. It is signed by
    /// itself after the same answer, beside permission records only.
    pub tap_statement: Option<Vec<u8>>,
}

/// The `ck-secret-use-envelope/v1` of a card that also has permission records.
#[derive(Clone)]
pub struct CardEnvelope {
    pub envelope: Vec<u8>,
    pub statements: Vec<Vec<u8>>,
}

/// The exact bytes to sign and the question that describes them. Only this module makes
/// one, and signing consumes it.
pub struct SignableText {
    input: Vec<u8>,
    tap_statement: Option<Vec<u8>>,
    question: String,
    /// What the question was written for, as [`question_digest`] gives it.
    question_digest: [u8; 32],
    key_fingerprint: String,
    tap_key: Option<Vec<u8>>,
}

/// Names everything that one answer lets the vault sign: SHA-256 of the input or, with a
/// statement about the second key, SHA-256 over the digests of the input and the statement.
fn question_digest(input: &[u8], tap_statement: Option<&[u8]>) -> [u8; 32] {
    let input = Sha256::digest(input);
    let Some(statement) = tap_statement else {
        return input.into();
    };
    let mut both = Sha256::new();
    both.update(input);
    both.update(Sha256::digest(statement));
    both.finalize().into()
}

/// The text by which the first key approves the second one, as Connected Devices takes it.
/// Neither value has a character that JSON would escape.
pub fn tap_key_statement(fingerprint: &str, tap_public_key: &[u8]) -> Vec<u8> {
    let key = BASE64_URL_SAFE_NO_PAD.encode(tap_public_key);
    format!(
        r#"{{"approval_key_fingerprint":"{fingerprint}","tap_public_key_b64url":"{key}","v":"{TAP_KEY_STATEMENT}"}}"#
    )
    .into_bytes()
}

const TAP_KEY_STATEMENT: &str = "ck-tap-key/v1";
const TAP_KEY_QUESTION: &str =
    "Say yes to everyday things on your computers with one press, without this check.";
/// Ends the question about a card when the second key is approved with it.
const TAP_KEY_ENDING: &str = " From then on, everyday permissions need only a press.";

impl std::fmt::Debug for SignableText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignableText { .. }")
    }
}

impl SignableText {
    pub fn question(&self) -> &str {
        &self.question
    }

    /// The input and the statement about the second key, if they are what the question was
    /// written for.
    pub(super) fn confirmed(&self) -> Option<(&[u8], Option<&[u8]>)> {
        let texts = (self.input.as_slice(), self.tap_statement.as_deref());
        (question_digest(texts.0, texts.1) == self.question_digest).then_some(texts)
    }

    /// The second key that the text approves. The vault must still hold it when it signs.
    pub(super) fn tap_key(&self) -> Option<&[u8]> {
        self.tap_key.as_deref()
    }

    pub(super) fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }
}

/// What the caller of [`EncryptedStore::read_approver_text`] knows without the text.
pub struct Reader<'a> {
    pub machine: &'a str,
    /// The key that is to sign.
    pub fingerprint: &'a str,
    pub now_ms: u64,
    /// The time on this computer's clock at a moment given in milliseconds.
    pub local_time: &'a dyn Fn(i64) -> Option<chrono::NaiveDateTime>,
    /// What people call the Fonso with an id. Called for each Fonso the question names. The
    /// answer needs no check: a name that isn't fit for the question is left out.
    pub fonso_name: &'a dyn Fn(&str) -> Option<String>,
}

struct Known<'a> {
    reader: &'a Reader<'a>,
    member: Option<String>,
    /// The only statement about a second key that may be signed: about the one the vault
    /// holds, for the key that is to sign.
    tap_statement: Option<Vec<u8>>,
    bot_name: &'a dyn Fn(&str) -> Option<String>,
}

impl<'a> std::ops::Deref for Known<'a> {
    type Target = Reader<'a>;

    fn deref(&self) -> &Reader<'a> {
        self.reader
    }
}

impl Known<'_> {
    /// A Fonso's name with the end of its id. Without a usable name, the whole id.
    fn fonso(&self, id: &str) -> Vec<Part> {
        match (self.fonso_name)(id).and_then(|name| named_fonso(id, &name)) {
            Some(fonso) => vec![name(fonso.name), words(fonso.id_end)],
            None => vec![words("Fonso "), name(id)],
        }
    }
}

impl EncryptedStore {
    /// Read `text` completely for the key that is to sign it.
    pub fn read_approver_text(
        &self,
        reader: &Reader<'_>,
        text: &ApprovalText,
    ) -> Result<Result<SignableText, TextNotSignable>, StoreOpError> {
        let (member, tap_key) = self
            .store
            .with_conn(|conn| {
                Ok((
                    federation_store::read_setting(conn, SELF_MEMBER_SETTING)?,
                    self.usable_tap_key(conn, reader.machine)?,
                ))
            })
            .map_err(StoreOpError::from)?;
        let known = Known {
            reader,
            member,
            tap_statement: tap_key
                .as_ref()
                .map(|key| tap_key_statement(reader.fingerprint, key)),
            bot_name: &|app_id| self.bot_name(app_id).ok().flatten(),
        };
        let approves_tap_key =
            text.tap_statement.is_some() || known.tap_statement.as_ref() == Some(&text.input);
        Ok(read_question(&known, text).map(|question| SignableText {
            input: text.input.clone(),
            tap_statement: text.tap_statement.clone(),
            question,
            question_digest: question_digest(&text.input, text.tap_statement.as_deref()),
            key_fingerprint: reader.fingerprint.to_owned(),
            tap_key: tap_key.filter(|_| approves_tap_key),
        }))
    }
}

fn read_question(known: &Known<'_>, text: &ApprovalText) -> Result<String, TextNotSignable> {
    let (input, statements) = (text.input.as_slice(), text.statements.as_slice());
    let head: Value = serde_json::from_slice(input).map_err(|_| Unreadable)?;
    need(text.tap_statement.is_none() || text.tap_statement == known.tap_statement)?;
    match head.get("kind").and_then(Value::as_str) {
        Some("fleet-signature/v1") => {
            need(statements.len() == 1 && text.envelope.is_none())?;
            return permission_card(known, text, |records| {
                let signer = Signer::Device {
                    fingerprint: known.fingerprint.to_owned(),
                };
                Some(signing_input(&records.first()?.record, &signer))
            });
        }
        Some("signature-list/v1") => {
            return permission_card(known, text, |_| {
                let parts = text.envelope.iter().map(|card| &card.envelope);
                let digests = statements.iter().chain(parts);
                let digests: Vec<_> = digests.map(|part| sha256_hex_of_bytes(part)).collect();
                let signer = Signer::Device {
                    fingerprint: known.fingerprint.to_owned(),
                };
                list_signing_input(&digests, &signer).ok()
            });
        }
        _ => {}
    }
    need(text.payloads.is_none() && text.envelope.is_none() && text.tap_statement.is_none())?;
    let one = || match statements {
        [statement] => Ok(statement.as_slice()),
        _ => Err(Unreadable),
    };
    // Each branch hands the tag it matched to the reader that also verifies this envelope.
    let question = match head.get("v").and_then(Value::as_str) {
        Some("ck-secret-use-envelope/v1") => {
            let card = secret_envelope(known, input, statements)?;
            compose(with_number(card.first, card.count, "requests"))
        }
        Some("ck-manifest-binding-envelope/v1") => manifest_envelope(known, input, one()?),
        Some("ck-vault-access-envelope/v1") => access_envelope(known, input, one()?),
        Some("ck-vault-recovery-passkey-envelope/v1") => passkey_envelope(known, input, one()?),
        Some(TAP_KEY_STATEMENT) => {
            let expected = known.tap_statement.as_deref();
            need(one()? == input && expected == Some(input)).map(|()| TAP_KEY_QUESTION.to_owned())
        }
        _ => Err(Unreadable),
    };
    Ok(question?)
}

/// The other computers refuse a text issued later than their clock. Signing one would store
/// up an approval for later, while the question speaks of now.
fn not_from_the_future(now_ms: u64, issued_at_ms: u64) -> Read<()> {
    need(issued_at_ms <= now_ms.saturating_add(SECRET_ISSUE_SKEW_LIMIT_MS as u64))
}

// ---- the question --------------------------------------------------------------------

/// One piece of the question. The words always stay whole: they say what is allowed and for
/// how long.
enum Part {
    Words(String),
    /// Something the approval is about. It must be readable as it is. A cut name carries a
    /// short code of the whole name, so two names never give the same question.
    Name(String),
    /// Where something may be used, often a list. Like a name, but it is cut first.
    Destination(String),
    /// More about what is allowed. It gives way before everything else.
    Detail(String),
}

use Part::{Destination, Detail, Name, Words};

fn words(text: impl Into<String>) -> Part {
    Words(text.into())
}

fn name(text: impl Into<String>) -> Part {
    Name(text.into())
}

const CUT_CODE_CHARS: usize = 6;
/// Below this a cut name says too little to be a question about it.
const MIN_CUT_NAME: usize = 16;
const MIN_DETAIL: usize = 24;
/// The part of a name that comes before the rest of a destination. Ordinary names fit.
const NAME_FIRST: usize = 64;

/// Give each piece as much as it wants. If that's too much, the shorter ones come first and
/// leave their unused share to the longer ones.
fn hand_out(budget: &mut usize, wants: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut wants: Vec<_> = wants
        .enumerate()
        .map(|(index, want)| (want, index))
        .collect();
    wants.sort_unstable();
    let mut given = vec![0; wants.len()];
    for (position, &(want, index)) in wants.iter().enumerate() {
        given[index] = want.min(*budget / (wants.len() - position));
        *budget -= given[index];
    }
    given
}

fn compose(parts: Vec<Part>) -> Read<String> {
    let mut left = MAX_OPERATOR_SUMMARY_SCALARS;
    // For each part, its length if it can be cut, and what it gets before the others.
    let mut lengths = vec![0; parts.len()];
    let mut first = vec![0; parts.len()];
    let mut detail_length = 0;
    for (index, part) in parts.iter().enumerate() {
        let (text, before_others) = match part {
            Words(text) => {
                left = left.checked_sub(text.chars().count()).ok_or(Unreadable)?;
                continue;
            }
            Detail(text) => {
                detail_length = clean_label(text).chars().count();
                continue;
            }
            Name(text) => (text, NAME_FIRST),
            Destination(text) => (text, MIN_CUT_NAME),
        };
        need(clean_label(text) == *text)?;
        lengths[index] = text.chars().count();
        first[index] = lengths[index].min(before_others);
    }
    let kept_for_detail = detail_length.min(MIN_DETAIL);
    let mut budget = left.checked_sub(kept_for_detail).ok_or(Unreadable)?;
    let mut allowed = hand_out(&mut budget, first.into_iter());
    let missing = lengths
        .iter()
        .zip(&allowed)
        .map(|(length, got)| length - got);
    let more = hand_out(&mut budget, missing);
    for ((got, more), length) in allowed.iter_mut().zip(more).zip(lengths) {
        *got += more;
        need(*got == length || *got >= MIN_CUT_NAME)?;
    }
    let detail_budget = budget + kept_for_detail;
    let mut question = String::new();
    for (part, allowed) in parts.into_iter().zip(allowed) {
        match part {
            Words(text) => question.push_str(&text),
            Name(text) | Destination(text) => question.push_str(&cut_name(&text, allowed)),
            Detail(text) => {
                let text = clean_label(&text);
                if text.chars().count() <= detail_budget {
                    question.push_str(&text);
                } else {
                    question.extend(text.chars().take(detail_budget - 1));
                    question.push('…');
                }
            }
        }
    }
    Ok(question)
}

fn cut_name(text: &str, allowed: usize) -> String {
    let length = text.chars().count();
    if length <= allowed {
        return text.to_owned();
    }
    let kept = allowed - CUT_CODE_CHARS - 2;
    let tail = kept / 2;
    let head: String = text.chars().take(kept - tail).collect();
    let end: String = text.chars().skip(length - tail).collect();
    let code = sha256_hex_of_bytes(text.as_bytes());
    format!("{head}…{}…{end}", &code[..CUT_CODE_CHARS])
}

/// A question about several things names the first one and the number.
fn with_number(first: Vec<Part>, count: usize, noun: &str) -> Vec<Part> {
    named(first, 1, count, noun)
}

/// End a question that names the first `shown` of `count` things.
fn named(mut parts: Vec<Part>, shown: usize, count: usize, noun: &str) -> Vec<Part> {
    if count > shown {
        parts.push(words(format!(", and {} more", count - shown)));
    }
    parts.push(words("."));
    if count > 1 {
        parts.push(words(format!(" {count} {noun}, listed in Alfonso.")));
    }
    parts
}

/// The question about a card. With the second key it ends with the sentence about that key,
/// which stays whole. What isn't needed to name the first permission gives way to it: the
/// list of actions, and the second mention of how many permissions there are.
fn card_question(
    first: impl Fn() -> Read<Vec<Part>>,
    count: usize,
    mut full: Vec<Part>,
    with_tap_key: bool,
) -> Read<String> {
    if !with_tap_key {
        return compose(full);
    }
    full.push(words(TAP_KEY_ENDING));
    compose(full).or_else(|_| {
        let mut short = first()?;
        if count > 1 {
            short.push(words(format!(", and {} more", count - 1)));
        }
        short.push(words("."));
        short.push(words(TAP_KEY_ENDING));
        compose(short)
    })
}

/// Whether nothing has to be cut when `ending` follows.
fn fits_whole(parts: &[Part], ending: &str) -> bool {
    let length = |part: &Part| match part {
        Words(text) | Name(text) | Destination(text) | Detail(text) => text.chars().count(),
    };
    parts.iter().map(length).sum::<usize>() + ending.chars().count() <= MAX_OPERATOR_SUMMARY_SCALARS
}

fn duration_words(duration: &str) -> Read<&'static str> {
    Ok(match duration {
        "once" => " once",
        "hour" => " for an hour",
        "session" => " for a day",
        "permanent" => " until you remove it",
        _ => return Err(Unreadable),
    })
}

fn until(known: &Known<'_>, expires_at_ms: Option<i64>) -> Read<String> {
    let Some(at) = expires_at_ms else {
        return Ok(" until you remove it".into());
    };
    let at = (known.local_time)(at).ok_or(Unreadable)?;
    Ok(format!(" until {}", at.format("%-d %b %Y, %H:%M")))
}

/// The start of a computer's id, as the approval cards show it.
fn short_computer(id: &str) -> &str {
    let id = id.strip_prefix(MEMBER_ID_PREFIX).unwrap_or(id);
    id.get(..8).unwrap_or(id)
}

fn place(known: &Known<'_>, member: &str) -> Vec<Part> {
    if known.member.as_deref() == Some(member) {
        Vec::new()
    } else {
        vec![
            words(" on the computer "),
            name(short_computer(member).to_owned()),
        ]
    }
}

// ---- permission records --------------------------------------------------------------

struct PermissionRecord {
    record: Record,
    computers: Vec<String>,
    payload: GrantPayload,
}

/// A card's permission records, and its envelope if it has one. `signed_text` makes the only
/// text that may be signed for them.
fn permission_card(
    known: &Known<'_>,
    text: &ApprovalText,
    signed_text: impl FnOnce(&[PermissionRecord]) -> Option<Vec<u8>>,
) -> Result<String, TextNotSignable> {
    let payloads = text.payloads.as_deref().unwrap_or_default();
    need(!payloads.is_empty() && payloads.len() == text.statements.len())?;
    let mut seen = HashSet::new();
    let mut records = Vec::new();
    for (index, (record, payload)) in text.statements.iter().zip(payloads).enumerate() {
        let read = need(seen.insert(record))
            .and_then(|()| permission_record(known.now_ms, record, payload))
            .map_err(|fault| fault.at(FaultyPart::Record(index)))?;
        records.push(read);
    }
    let envelope = text
        .envelope
        .as_ref()
        .map(|card| {
            let read = secret_envelope(known, &card.envelope, &card.statements)?;
            // A card that gives permissions doesn't also delete.
            need(!read.delete)?;
            Ok(read)
        })
        .transpose()
        .map_err(|fault: Unreadable| fault.at(FaultyPart::Envelope))?;
    need(signed_text(&records).is_some_and(|expected| expected == text.input))?;

    let rows: Vec<_> = records
        .iter()
        .flat_map(|record| record.payload.rows().iter().map(move |row| (record, row)))
        .collect();
    let (first_record, first_row) = *rows.first().ok_or(Unreadable)?;
    let first = || permission(known, first_record, first_row);
    let with_tap_key = text.tap_statement.is_some();
    if text.statements.len() == 1 && envelope.is_none() {
        let mut parts = with_number(first()?, rows.len(), "permissions");
        if rows.len() == 1 && first_row.subject().kind != SubjectKind::Secret {
            let labels: Vec<_> = first_row
                .groups()
                .iter()
                .map(|group| group.label.as_str())
                .chain(
                    first_row
                        .actions()
                        .iter()
                        .map(|action| action.label.as_str()),
                )
                .collect();
            parts.push(words(" Allowed: "));
            parts.push(Detail(labels.join(", ")));
        }
        return Ok(card_question(first, rows.len(), parts, with_tap_key)?);
    }

    let count = rows.len() + envelope.as_ref().map_or(0, |envelope| envelope.count);
    let second = match (rows.get(1), envelope) {
        (Some((record, row)), _) => permission(known, record, row)?,
        (None, Some(envelope)) => envelope.first,
        (None, None) => return Err(Unreadable.into()),
    };
    let mut both = first()?;
    both.push(words(if count == 2 { ", and " } else { ", " }));
    both.extend(continued(second));
    let both = named(both, 2, count, "permissions");
    let ending = if with_tap_key { TAP_KEY_ENDING } else { "" };
    let full = if fits_whole(&both, ending) {
        both
    } else {
        with_number(first()?, count, "permissions")
    };
    Ok(card_question(first, count, full, with_tap_key)?)
}

/// The same request inside a sentence that has already begun.
fn continued(mut parts: Vec<Part>) -> Vec<Part> {
    if let Some(Words(text)) = parts.first_mut() {
        if let Some(first) = text.get_mut(..1) {
            first.make_ascii_lowercase();
        }
    }
    parts
}

fn permission_record(now_ms: u64, record: &[u8], payload: &[u8]) -> Read<PermissionRecord> {
    let record = Record::decode(record).map_err(|_| Unreadable)?;
    let Record::Grant(grant) = &record else {
        return Err(Unreadable);
    };
    let Computers::Listed(computers) = &grant.computers else {
        return Err(Unreadable);
    };
    not_from_the_future(now_ms, grant.issued_at_ms)?;
    let payload = GrantPayload::decode(
        payload,
        RecordFacts {
            id: &grant.id,
            computers,
            payload_digest: &grant.payload_digest,
            issued_at_ms: grant.issued_at_ms as i64,
        },
    )
    .map_err(|_| Unreadable)?;
    need(payload.issuer() == grant.issuer)?;
    if payload.issuer() == crate::contract::MODULE_ID {
        need(payload.rows().iter().all(github_labels_are_true))?;
    }
    Ok(PermissionRecord {
        computers: computers.clone(),
        payload,
        record,
    })
}

/// What one row of a record allows, where and for how long, without the end of the sentence.
fn permission(known: &Known<'_>, record: &PermissionRecord, row: &Row) -> Read<Vec<Part>> {
    let holder = holder_parts(known, row.holder());
    let subject = subject_parts(known, row.subject())?;
    let decision = record.payload.decision();
    let mut parts = match decision {
        Decision::Use => vec![words("Allow ")],
        Decision::Install | Decision::InstallAndUse => vec![words("Install ")],
        Decision::KeepExisting => vec![words("Let ")],
    };
    match decision {
        Decision::Use => {
            parts.extend(holder);
            parts.push(words(" to use "));
            parts.extend(subject);
        }
        Decision::KeepExisting => {
            parts.extend(holder);
            parts.push(words(" keep using "));
            parts.extend(subject);
        }
        Decision::Install => {
            parts.extend(subject);
            parts.push(words(" for "));
            parts.extend(holder);
        }
        Decision::InstallAndUse => {
            parts.extend(subject);
            parts.push(words(" and allow "));
            parts.extend(holder);
            parts.push(words(" to use it"));
        }
    }
    parts.extend(row.resource().into_iter().flat_map(resource_parts));
    match record.computers.as_slice() {
        [own] if own == known.machine => {}
        [other] => {
            parts.push(words(" on the computer "));
            parts.push(name(short_computer(other).to_owned()));
        }
        all => parts.push(words(format!(" on {} computers", all.len()))),
    }
    parts.push(words(until(known, record.payload.expires_at_ms())?));
    Ok(parts)
}

/// This vault enforces its own GitHub permissions by digest. A label that says something
/// else than the digest would put a false line in the question.
fn github_labels_are_true(row: &Row) -> bool {
    let vocabulary = &DEFAULT_GITHUB_VOCABULARY;
    row.subject().kind != SubjectKind::Bot
        || (row.actions().iter().all(|action| {
            vocabulary.check_display(
                &action.id,
                &action.definition_digest,
                &action.label,
                action.effect.as_str(),
            ) != GithubActionSupport::DisplayMismatch
        }) && row.groups().iter().all(|group| {
            vocabulary.check_group_display(
                &group.id,
                &group.digest,
                &group.label,
                group.effect.as_str(),
            ) != GithubActionSupport::DisplayMismatch
        }))
}

fn holder_parts(known: &Known<'_>, holder: &Holder) -> Vec<Part> {
    match holder {
        Holder::Agent { agent_id, workers } => {
            let mut parts = known.fonso(agent_id);
            if *workers == Some(true) {
                parts.push(words(" and its workers"));
            }
            parts
        }
        Holder::Project { project_root } => vec![words("the project "), name(project_root)],
        Holder::Package { name: package } => vec![words("the plugin "), name(package)],
        Holder::Computer => vec![words("everything on the computer")],
        Holder::Flow {
            flow_id, version, ..
        } => flow_parts(flow_id, *version),
    }
}

fn flow_parts(flow_id: &str, version: impl std::fmt::Display) -> Vec<Part> {
    vec![
        words("the automation "),
        name(flow_id),
        words(format!(" (version {version})")),
    ]
}

fn subject_parts(known: &Known<'_>, subject: &Subject) -> Read<Vec<Part>> {
    let id = subject.id.as_str();
    let mut parts = match subject.kind {
        SubjectKind::Bot => {
            let slug = id
                .strip_prefix("github_app:")
                .and_then(|app| (known.bot_name)(app));
            vec![words("the bot "), name(slug.as_deref().unwrap_or(id))]
        }
        SubjectKind::Connection => vec![words("the connection "), name(id)],
        SubjectKind::Package => vec![words("the plugin "), name(id)],
        SubjectKind::Ability => vec![words("the ability "), name(id)],
        SubjectKind::Credential => vec![words("the sign-in "), name(id)],
        SubjectKind::Secret => vec![words("the secret "), name(id)],
    };
    if let Some(destination) = &subject.destination {
        parts.extend(destination_parts(destination)?);
    }
    Ok(parts)
}

fn destination_parts(destination: &SecretDestination) -> Read<Vec<Part>> {
    let kind = destination.kind.as_str();
    if destination.kind == SecretKind::LocalProgram {
        let users: Option<Vec<_>> = destination.r#use["targets"]
            .as_array()
            .and_then(|targets| targets.iter().map(|t| t["user"].as_str()).collect());
        let users = users.ok_or(Unreadable)?;
        return Ok(vec![words(" with sudo as "), name(users.join(", "))]);
    }
    let scope = scope_from_use(kind, &destination.r#use).ok_or(Unreadable)?;
    Ok(vec![words(" for "), Destination(targets(&scope))])
}

fn resource_parts(resource: &Resource) -> Vec<Part> {
    let key = resource.key.as_str();
    match resource.kind {
        ResourceKind::Repository => {
            vec![
                words(" in "),
                name(key.strip_prefix("github:").unwrap_or(key)),
            ]
        }
        ResourceKind::Account => vec![words(" with the account "), name(key)],
        ResourceKind::MailDomain => vec![words(" for mail to "), name(key)],
        ResourceKind::Host => vec![words(" for "), name(key)],
        ResourceKind::Folder => vec![words(" in the folder "), name(key)],
        ResourceKind::Target => vec![words(" for the target "), name(key)],
    }
}

// ---- the second key -------------------------------------------------------------------

/// One permission record that a person answered with a press, without "Verify it's you".
#[derive(Clone)]
pub struct TapText {
    pub input: Vec<u8>,
    /// The record that `input` names by its digest.
    pub statement: Vec<u8>,
    /// The grant payload that the record names.
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TapRefusal {
    KeyMissing,
    NotSignable,
    /// A readable permission that needs the first key and so a check of the person.
    NotEveryday,
}

/// Whether a press is enough for this permission.
///
/// This is to be the answer of `everyday(&GrantPayload)` in `cingulate-grant`, which every
/// guard asks as well. No published version has that function yet, so nothing is everyday.
/// The vault never decides this by a list of its own: two lists would come to differ.
pub(super) fn is_everyday(_payload: &GrantPayload) -> bool {
    false
}

/// Read `text` completely for the second key with `fingerprint`. Nobody reads a question
/// here, so anything but one plain permission is refused.
pub(super) fn check_tap_text(
    fingerprint: &str,
    now_ms: u64,
    text: &TapText,
    everyday: impl Fn(&GrantPayload) -> bool,
) -> Result<(), TapRefusal> {
    let read = permission_record(now_ms, &text.statement, &text.payload)
        .map_err(|_| TapRefusal::NotSignable)?;
    let signer = Signer::Device {
        fingerprint: fingerprint.to_owned(),
    };
    if signing_input(&read.record, &signer) != text.input
        || read.payload.decision() != Decision::Use
    {
        return Err(TapRefusal::NotSignable);
    }
    // For what the vault itself guards, nothing is everyday, whatever the library says.
    if read.payload.issuer() == crate::contract::MODULE_ID || !everyday(&read.payload) {
        return Err(TapRefusal::NotEveryday);
    }
    Ok(())
}

// ---- saved secrets, local programs, automations and deletes ----------------------------

/// A statement of a `ck-secret-use-envelope/v1` item.
struct SecretStatement {
    request_id: String,
    expires_at_ms: i64,
    /// The durations the card offered; empty for a delete.
    durations: Vec<String>,
    /// What comes before and after the words for the duration.
    asks: Vec<Part>,
    place: Vec<Part>,
}

/// What a `ck-secret-use-envelope/v1` answers.
struct SecretCard {
    /// The first item, without the end of the sentence.
    first: Vec<Part>,
    count: usize,
    delete: bool,
}

fn secret_envelope(known: &Known<'_>, input: &[u8], statements: &[Vec<u8>]) -> Read<SecretCard> {
    let envelope =
        ApprovalEnvelope::parse_canonical(input, known.fingerprint).map_err(|_| Unreadable)?;
    not_from_the_future(known.now_ms, envelope.issued_at_ms)?;
    need(statements.len() == envelope.items.len())?;
    let delete = envelope.decision == "delete";
    let mut first = None;
    for (item, bytes) in envelope.items.iter().zip(statements) {
        need(sha256_hex_of_bytes(bytes) == item.statement_sha256)?;
        let statement = secret_statement(known, bytes)?;
        need(statement.request_id == item.request_id)?;
        need(statement.durations.is_empty() == delete)?;
        // The vault accepts an answer only with exactly this end, so any other one would
        // make the words for the duration false.
        let ends = match envelope.duration.as_str() {
            "none" if delete => Some(statement.expires_at_ms as u64),
            duration if statement.durations.iter().any(|d| d == duration) => match duration {
                "once" => envelope.issued_at_ms.checked_add(600_000),
                "hour" => envelope.issued_at_ms.checked_add(3_600_000),
                "session" => envelope.issued_at_ms.checked_add(86_400_000),
                "permanent" | "version" => Some(0),
                _ => None,
            },
            _ => None,
        };
        need(ends == Some(envelope.grant_expires_at_ms))?;
        first.get_or_insert(statement);
    }
    let first = first.ok_or(Unreadable)?;
    let mut parts = first.asks;
    // An automation's approval ends with its version, which its name already says.
    if !delete && envelope.duration != "version" {
        parts.push(words(duration_words(&envelope.duration)?));
    }
    parts.extend(first.place);
    Ok(SecretCard {
        first: parts,
        count: statements.len(),
        delete,
    })
}

fn secret_statement(known: &Known<'_>, bytes: &[u8]) -> Read<SecretStatement> {
    let statement: Value = serde_json::from_slice(bytes).map_err(|_| Unreadable)?;
    let (rebuilt, asks) = rebuild_secret_statement(known, &statement).ok_or(Unreadable)?;
    // Also refuses duplicate members, which the parser would drop.
    need(rebuilt == bytes)?;
    let text = |key: &str| statement[key].as_str().ok_or(Unreadable);
    let (request_id, member) = (text("request_id")?, text("member_id")?);
    let expires_at_ms = statement["request_expires_at_ms"]
        .as_i64()
        .filter(|at| (0..=MAX_SECRET_JSON_INTEGER as i64).contains(at))
        .ok_or(Unreadable)?;
    need(valid_ulid(request_id) && valid_member_id(member))?;
    let mut place = place(known, member);
    if let Some(asker) = statement.get("asking_member_id") {
        let asker = asker.as_str().ok_or(Unreadable)?;
        need(valid_member_id(asker))?;
        place.push(words(", asked from the computer "));
        place.push(name(short_computer(asker).to_owned()));
    }
    let durations = match statement.get("durations") {
        Some(list) => serde_json::from_value(list.clone()).map_err(|_| Unreadable)?,
        None => Vec::new(),
    };
    Ok(SecretStatement {
        request_id: request_id.to_owned(),
        expires_at_ms,
        durations,
        asks,
        place,
    })
}

/// The bytes the vault's own encoder writes for this statement, and what it asks.
fn rebuild_secret_statement(known: &Known<'_>, statement: &Value) -> Option<(Vec<u8>, Vec<Part>)> {
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let id = statement["request_id"].as_str()?;
    let member = statement["member_id"].as_str()?;
    let expiry = statement["request_expires_at_ms"].as_i64()?;
    let asker = match statement.get("asking_member_id") {
        None => "",
        Some(asker) => asker.as_str().filter(|asker| !asker.is_empty())?,
    };
    let secret = &statement["secret"];
    let mut rebuilt;
    let asks = match statement["v"].as_str()? {
        "ck-secret-use-statement/v1"
        | agent_secret::USE_STATEMENT_V2
        | agent_secret::USE_STATEMENT_V3
        | agent_secret::USE_STATEMENT_FLEET => {
            let secret_name = secret["name"].as_str()?;
            agent_secret::validate_name(secret_name).ok()?;
            let incarnation = secret["incarnation"].as_str()?;
            let scope = scope_from_use(secret["kind"].as_str()?, &statement["use"])?;
            let call = asking_call(statement, secret_name, None)?;
            rebuilt = if statement["v"] == agent_secret::USE_STATEMENT_FLEET {
                agent_secret::fleet_approval_statement(
                    id,
                    member,
                    incarnation,
                    &call,
                    &scope,
                    expiry,
                )
                .ok()?
            } else {
                agent_secret::approval_statement_for_asker(
                    id,
                    member,
                    incarnation,
                    &call,
                    &scope,
                    expiry,
                    asker,
                )
            };
            let mut parts = vec![words("Allow ")];
            parts.extend(asker_parts(known, &call)?);
            parts.extend([
                words(" to use the secret "),
                name(secret_name),
                words(" for "),
                Destination(targets(&scope)),
            ]);
            parts
        }
        agent_secret::LOCAL_USE_STATEMENT | agent_secret::LOCAL_USE_STATEMENT_FLEET => {
            let mut members = serde_json::Map::new();
            for key in [
                "program", "use", "target", "command", "workdir", "purpose", "expects", "undoable",
            ] {
                if let Some(value) = statement.get(key) {
                    members.insert(key.to_owned(), value.clone());
                }
            }
            let local = LocalUse::from_value(&Value::Object(members)).ok()?;
            let key = &statement["key"];
            let (subject, incarnation, fingerprint) = if local.is_ssh() {
                (
                    text(&key["credential_id"])?,
                    text(&key["incarnation"])?,
                    Some(text(&key["fingerprint"])?),
                )
            } else {
                let subject = text(&secret["name"])?;
                agent_secret::validate_name(&subject).ok()?;
                (subject, text(&secret["incarnation"])?, None)
            };
            let call = asking_call(statement, &subject, Some(&local))?;
            let build = if statement["v"] == agent_secret::LOCAL_USE_STATEMENT_FLEET {
                agent_secret::fleet_local_approval_statement(
                    id,
                    member,
                    &incarnation,
                    &call,
                    &local,
                    fingerprint.as_deref(),
                    expiry,
                )
            } else {
                agent_secret::local_approval_statement(
                    id,
                    member,
                    &incarnation,
                    &call,
                    &local,
                    fingerprint.as_deref(),
                    expiry,
                    asker,
                )
            };
            rebuilt = build.ok()?;
            let mut parts = vec![words("Allow ")];
            parts.extend(asker_parts(known, &call)?);
            if local.is_ssh() {
                let target = &statement["target"];
                let (host, port) = (target["host"].as_str()?, target["port"].as_u64()?);
                parts.extend([
                    words(" to sign in to "),
                    name(format!("{}@{host}", local.user())),
                    words(format!(" port {port} with the SSH key ")),
                    name(subject),
                ]);
            } else {
                parts.extend([
                    words(" to run "),
                    name(statement["command"].as_str()?),
                    words(" with sudo as "),
                    name(local.user()),
                ]);
            }
            parts
        }
        "ck-secret-flow-statement/v1"
        | agent_secret::FLOW_STATEMENT_V2
        | agent_secret::FLOW_STATEMENT_V3 => {
            let secret_name = secret["name"].as_str()?;
            agent_secret::validate_name(secret_name).ok()?;
            let flow: FlowIdentity = serde_json::from_value(statement["flow"].clone()).ok()?;
            let (methods, plain_use) = split_methods(&statement["use"])?;
            let scope = scope_from_use(secret["kind"].as_str()?, &plain_use)?;
            rebuilt = agent_secret::flow_approval_statement_for_asker(
                id,
                member,
                secret["incarnation"].as_str()?,
                secret_name,
                &flow,
                &scope,
                methods.as_deref(),
                expiry,
                asker,
            )
            .ok()?;
            let mut parts = vec![words("Allow ")];
            parts.extend(flow_parts(&flow.flow_id, flow.version));
            parts.extend([
                words(" to use the secret "),
                name(secret_name),
                words(" for "),
                Destination(targets(&scope)),
            ]);
            parts
        }
        tag @ ("ck-secret-flow-credential-statement/v1"
        | "ck-secret-flow-credential-statement/v2"
        | "ck-secret-flow-connect-statement/v1"
        | "ck-secret-flow-connect-statement/v2") => {
            let fleet = tag.ends_with("/v2");
            let flow: FlowIdentity = serde_json::from_value(statement["flow"].clone()).ok()?;
            let target = &statement["use"];
            let methods: Vec<String> = serde_json::from_value(target["methods"].clone()).ok()?;
            let (host, path_prefix) = (target["host"].as_str()?, target["path_prefix"].as_str()?);
            let (subject, selector, called) = if let Some(credential) = statement.get("credential")
            {
                let id = credential["id"].as_str()?;
                let selector = FlowCredentialSelector::Credential {
                    id,
                    incarnation: credential["incarnation"].as_str()?,
                    fleet,
                };
                (
                    credential,
                    selector,
                    vec![words(" to use the sign-in "), name(id)],
                )
            } else {
                let connect = statement.get("connect")?;
                let provider = connect["provider"].as_str()?;
                let selector = FlowCredentialSelector::Connect {
                    provider,
                    connect_ref: connect["connect_ref"].as_str()?,
                    fleet,
                };
                (
                    connect,
                    selector,
                    vec![words(" to use the new sign-in for "), name(provider)],
                )
            };
            let bytes = agent_secret::credential_flow_approval_statement(
                id,
                member,
                &flow,
                subject["name"].as_str()?,
                selector,
                agent_secret::CredentialFlowUse {
                    host,
                    location: target["location"].as_str()?,
                    methods: &methods,
                    path_prefix,
                },
                expiry,
            )
            .ok()?;
            let mut parts = vec![words("Allow ")];
            parts.extend(flow_parts(&flow.flow_id, flow.version));
            parts.extend(called);
            parts.extend([words(" at "), Destination(format!("{host}{path_prefix}"))]);
            return Some((bytes, parts));
        }
        tag @ ("ck-secret-delete-statement/v1" | agent_secret::SYNC_DELETE_STATEMENT_TAG) => {
            let (secret_name, kind) = (secret["name"].as_str()?, secret["kind"].as_str()?);
            agent_secret::validate_name(secret_name).ok()?;
            if !matches!(kind, "agent_api_key" | "site_login" | "local_program") {
                return None;
            }
            rebuilt = agent_secret::delete_statement(
                id,
                member,
                secret_name,
                kind,
                secret["incarnation"].as_str()?,
                expiry,
            );
            let everywhere = tag == agent_secret::SYNC_DELETE_STATEMENT_TAG;
            if everywhere {
                let items: Vec<SyncResolveCandidate> =
                    serde_json::from_value(statement["items"].clone()).ok()?;
                if !valid_sync_items(&items) {
                    return None;
                }
                rebuilt["v"] = json!(tag);
                rebuilt["items"] = json!(items);
                rebuilt["all_computers"] = json!(true);
            }
            vec![
                words("Delete the secret "),
                name(secret_name),
                words(if everywhere {
                    " on all your computers"
                } else {
                    ""
                }),
            ]
        }
        _ => return None,
    };
    rebuilt.sort_all_objects();
    Some((serde_json::to_vec(&rebuilt).ok()?, asks))
}

/// The scope a statement's `use` object describes, checked as a stored scope is.
fn scope_from_use(kind: &str, fields: &Value) -> Option<SecretScope> {
    let text = |key: &str| fields.get(key).and_then(Value::as_str);
    let list = |key: &str| fields.get(key).map(Value::to_string);
    SecretScope::from_columns(
        kind,
        text("host"),
        text("path_prefix").filter(|prefix| !prefix.is_empty()),
        text("location"),
        text("origin"),
        list("rules").or_else(|| list("origins")).as_deref(),
    )
    .ok()
}

fn split_methods(fields: &Value) -> Option<(Option<Vec<String>>, Value)> {
    let mut plain = fields.clone();
    let methods = plain.as_object_mut()?.remove("methods");
    let methods = methods.map(serde_json::from_value).transpose().ok()?;
    Some((methods, plain))
}

fn targets(scope: &SecretScope) -> String {
    let at = |host: &str, prefix: Option<&str>| format!("{host}{}", prefix.unwrap_or(""));
    match scope {
        SecretScope::ApiKey {
            host, path_prefix, ..
        } => at(host, path_prefix.as_deref()),
        SecretScope::ApiKeyRules { rules, .. } => rules
            .iter()
            .map(|rule| at(&rule.host, rule.path_prefix.as_deref()))
            .collect::<Vec<_>>()
            .join(", "),
        SecretScope::SiteLogin { origin } => origin.clone(),
        SecretScope::SiteLoginOrigins { origins } => origins.join(", "),
        SecretScope::LocalProgram { .. } => "sudo".into(),
    }
}

/// The call a statement was written for. The encoder reads only the signed members, so the
/// sender and an API target's details can hold any value.
fn asking_call(statement: &Value, subject: &str, local: Option<&LocalUse>) -> Option<SecretUse> {
    let scope = &statement["scope"];
    let agent_id = match statement.get("agent_id")? {
        Value::Null => None,
        agent => Some(agent.as_str()?.to_owned()),
    };
    Some(SecretUse {
        name: subject.to_owned(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: scope["owner"].as_str()?.to_owned(),
            kind: scope["kind"].as_str()?.to_owned(),
            scope_ref: scope["ref"].as_str()?.to_owned(),
            epoch: scope["epoch"].as_u64()?,
        },
        worker_parent: None,
        coverage: statement["coverage"].as_str()?.to_owned(),
        agent_id,
        target: match local {
            Some(local) => UseTarget::LocalProgram(local.clone()),
            None => UseTarget::SiteLogin {
                origin: String::new(),
            },
        },
    })
}

fn asker_parts(known: &Known<'_>, call: &SecretUse) -> Option<Vec<Part>> {
    let (kind, whole_team) = (
        call.scope.kind.as_str(),
        match call.coverage.as_str() {
            "scope" => false,
            "agent_and_workers" => true,
            _ => return None,
        },
    );
    let who = match kind {
        "head" => "",
        "worker" => "a worker of ",
        "ephemeral" => "a short task of ",
        _ => return None,
    };
    let mut parts = match &call.agent_id {
        Some(agent) => {
            let mut parts = vec![words(who)];
            parts.extend(known.fonso(agent));
            parts
        }
        // Without a Fonso's id, the asking session is all the text names.
        None => vec![
            words("the session "),
            name(&call.scope.scope_ref),
            words(" of "),
            name(
                call.scope
                    .owner
                    .strip_prefix("reserved:")
                    .unwrap_or(&call.scope.owner),
            ),
        ],
    };
    if whole_team {
        parts.push(words(" and its workers"));
    }
    Some(parts)
}

// ---- the envelopes about one request -------------------------------------------------

fn manifest_envelope(known: &Known<'_>, input: &[u8], statement: &[u8]) -> Read<String> {
    let envelope = ManifestBindingEnvelope::parse_canonical(input, known.fingerprint)
        .map_err(|_| Unreadable)?;
    not_from_the_future(known.now_ms, envelope.issued_at_ms)?;
    need(sha256_hex_of_bytes(statement) == envelope.statement_sha256)?;
    let read: ManifestBindingStatement =
        serde_json::from_slice(statement).map_err(|_| Unreadable)?;
    need(
        read.v == MANIFEST_BINDING_STATEMENT_V1
            && read.proposal_id == envelope.proposal_id
            && read.canonical_bytes().is_ok_and(|bytes| bytes == statement),
    )?;
    let permissions: Vec<_> = read
        .installation_permissions
        .iter()
        .map(|(permission, level)| format!("{permission} {level}"))
        .collect();
    let mut parts = vec![words("Allow ")];
    parts.extend(known.fonso(&read.agent_id));
    parts.extend([
        words(" to use the bot "),
        name(read.app_slug),
        words(" in "),
        name(read.repo),
        words(" until you remove it. Allowed: "),
        Detail(permissions.join(", ")),
    ]);
    compose(parts)
}

fn access_envelope(known: &Known<'_>, input: &[u8], statement: &[u8]) -> Read<String> {
    let envelope =
        parse_desktop_access_envelope(input, known.fingerprint).map_err(|_| Unreadable)?;
    not_from_the_future(known.now_ms, envelope.issued_at_ms)?;
    need(sha256_hex_of_bytes(statement) == envelope.statement_sha256)?;
    let read = AccessStatement::decode(statement).ok_or(Unreadable)?;
    need(read.request_id == envelope.request_id)?;
    let mut parts = match &read.final_name {
        Some(plugin) => vec![words("Connect the plugin "), name(plugin)],
        None => {
            let (kind, id) = read.principal.split_once(':').ok_or(Unreadable)?;
            let kind = match kind {
                "enrolled" => "the plugin ",
                "reserved" => "the CortexKit module ",
                _ => return Err(Unreadable),
            };
            vec![words(format!("Give {kind}")), name(id)]
        }
    };
    if let Some(grant) = read.grants.first() {
        let connects = read.final_name.is_some();
        let to = if connects { " and give it" } else { "" };
        parts.push(words(format!(
            "{to} {} access to ",
            grant.operation.as_str()
        )));
        parts.push(name(&grant.selector));
    }
    parts.push(words(" until you remove it"));
    if let Some(member) = &read.computer {
        parts.extend(place(known, member));
    }
    compose(with_number(parts, read.grants.len(), "permissions"))
}

fn passkey_envelope(known: &Known<'_>, input: &[u8], statement: &[u8]) -> Read<String> {
    let envelope = passkey_phone::Envelope::read_unverified(input, known.fingerprint)
        .map_err(|_| Unreadable)?;
    not_from_the_future(known.now_ms, envelope.issued_at_ms)?;
    need(sha256_hex_of_bytes(statement) == envelope.statement_sha256)?;
    let read = passkey_phone::Statement::decode(&BASE64_URL_SAFE_NO_PAD.encode(statement))
        .map_err(|_| Unreadable)?;
    need(read.request_id == envelope.request_id)?;
    let mut parts = vec![
        words("Make a recovery file that your passkey opens, for the recovery key "),
        name(read.recovery_key_id),
    ];
    parts.extend(place(known, &read.computer));
    parts.push(words("."));
    compose(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approver_question_cuts_a_destination_before_a_name() {
        let ask = |name_length: usize, hosts: usize| {
            let parts = vec![
                name("n".repeat(name_length)),
                words(" for "),
                Destination("h".repeat(hosts)),
                words(" once."),
            ];
            compose(parts).unwrap()
        };
        for question in [ask(64, 300), ask(300, 17), ask(300, 300)] {
            assert_eq!(question.chars().count(), 200);
            assert!(question.ends_with(" once."), "{question}");
        }
        assert!(ask(64, 300).starts_with(&format!("{} for h", "n".repeat(64))));
        assert!(ask(300, 17).contains(&format!(" for {} once", "h".repeat(17))));
    }

    #[test]
    fn approver_question_digest_covers_the_input_and_the_second_keys_statement() {
        let hex = |digest: [u8; 32]| -> String {
            digest.iter().map(|byte| format!("{byte:02x}")).collect()
        };
        // Computed with another program: SHA-256 over the two digests, the input's first.
        assert_eq!(
            hex(question_digest(b"input", Some(b"statement"))),
            "79cb00e9f1ee03f4687a22c4add7246ccd329c595f8eeb8e5365c9ea29d74631"
        );
        assert_eq!(
            hex(question_digest(b"input", None)),
            "c96c6d5be8d08a12e7b5cdc1b207fa6b2430974c86803d8891675e76fd992c20"
        );

        let asked = |input: &[u8], statement: Option<&[u8]>| SignableText {
            input: input.to_vec(),
            tap_statement: statement.map(<[u8]>::to_vec),
            question: String::new(),
            question_digest: question_digest(b"input", Some(b"statement")),
            key_fingerprint: String::new(),
            tap_key: None,
        };
        let same = asked(b"input", Some(b"statement"));
        assert_eq!(
            same.confirmed(),
            Some((b"input".as_slice(), Some(b"statement".as_slice())))
        );
        // The question was about both, so a change of either one leaves nothing to sign.
        for changed in [
            asked(b"other", Some(b"statement")),
            asked(b"input", Some(b"other")),
            asked(b"input", None),
            asked(b"statement", Some(b"input")),
        ] {
            assert_eq!(changed.confirmed(), None);
        }
    }

    /// Two long names around `words`, so that each gets half of what the words leave.
    fn two_names(share: usize) -> Read<String> {
        let long = |letter: &str| name(letter.repeat(MAX_OPERATOR_SUMMARY_SCALARS));
        let between = "-".repeat(MAX_OPERATOR_SUMMARY_SCALARS - 2 * share);
        compose(vec![long("a"), words(between), long("b")])
    }

    #[test]
    fn approver_question_cuts_names_to_16_characters_and_refuses_15() {
        let question = two_names(16).unwrap();
        assert_eq!(question.chars().count(), 200);
        assert!(question.starts_with("aaaa…") && question.ends_with("…bbbb"));
        assert_eq!(two_names(15), Err(Unreadable));
    }

    #[test]
    fn approver_question_keeps_24_characters_for_details_and_all_of_23() {
        let ask = |detail: usize| {
            let long = name("a".repeat(MAX_OPERATOR_SUMMARY_SCALARS));
            compose(vec![long, words(" "), Detail("d".repeat(detail))]).unwrap()
        };
        let shown = |question: &str| question.chars().skip_while(|c| *c != ' ').count() - 1;
        for detail in [23, 24, 25] {
            let question = ask(detail);
            assert_eq!(question.chars().count(), 200);
            assert_eq!(shown(&question), detail.min(24));
            assert_eq!(question.ends_with('…'), detail == 25);
        }
    }
}
