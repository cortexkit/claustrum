//! Reads an approval text completely and writes the question a person answers before the
//! vault signs it.
//!
//! The caller claims nothing: everything in the question comes from the signed bytes and
//! from the documents whose digests they hold. A statement is accepted only if the vault's
//! own encoder writes the same bytes from what was read, so an unknown version or member is
//! refused instead of being signed unseen. The only words from elsewhere are the names of
//! a Fonso, a bot and a target computer, which stand beside or for an id the text holds.

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use cingulate_grant::{
    resource_label, Decision, DenyAction, DenyComputers, DenyHolder, DenyPayload, DenyRecordFacts,
    DenyRow, GrantPayload, Holder, RecordFacts, Resource, ResourceKind, Row, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use cortexkit_fleet_records::{
    list_signing_input, signing_input, Computers, DenyLift, LiftedDeny, Record, Signer,
};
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
    fleet_record_guard::SECRET_ACTIONS,
    recovery::passkey_phone,
    recovery_transfer::{decode_approval_envelope, transfer_card, Statement},
    store::{
        access_approval::parse_desktop_access_envelope,
        access_request::AccessStatement,
        federation_store, sha256_hex_of_bytes,
        store_agent_secrets::{
            delete_elsewhere::statement_has_v3_tag,
            desktop::{
                approval_cutoff_ms, clean_label, cut_name, elsewhere_delete_question,
                select_elsewhere_label, MAX_OPERATOR_SUMMARY_SCALARS, MIN_CUT_NAME,
            },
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
    /// The part at fault, if it is one particular part of a card or of a lift.
    pub part: Option<FaultyPart>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultyPart {
    /// The position of a permission record or its payload or, for a lift, of a deny or its
    /// payload.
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
pub use cortexkit_fleet_records::MAX_DIGESTS as MAX_CARD_DIGESTS;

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
    /// For a `fleet-deny-lift/v1` record only: what it names by id and digest, in its order.
    pub denies: Option<Vec<LiftedDocuments>>,
}

/// A recovery transfer envelope is never a tap, batch or general approval text.
/// Reading one proves only the shape and the statement binding; the giver still
/// has to check that it owns the open request and that the local signer is eligible.
pub struct TransferText {
    input: Vec<u8>,
    statement: Statement,
    fingerprint: String,
    issued_at_ms: u64,
}

impl TransferText {
    /// Read the original envelope against its one original statement.
    pub fn read(input: Vec<u8>, statement: Statement) -> Option<Self> {
        use cingulate_statements::Device;

        transfer_card(&statement)?;
        let answer =
            decode_approval_envelope(&BASE64_URL_SAFE_NO_PAD.encode(&input), &statement).ok()?;
        let Device::ApprovalKey(fingerprint) = answer.device() else {
            return None;
        };
        Some(Self {
            input,
            statement,
            fingerprint: fingerprint.to_owned(),
            issued_at_ms: answer.issued_at_ms,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.input
    }

    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }
}

/// A `fleet-deny/v1` record that a lift ends, and the payload that says what it forbids.
#[derive(Clone)]
pub struct LiftedDocuments {
    pub record: Vec<u8>,
    pub payload: Vec<u8>,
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
    denies: Vec<LiftedDocuments>,
    question: String,
    /// What the question was written for, as [`question_digest`] gives it.
    question_digest: [u8; 32],
    key_fingerprint: String,
    tap_key: Option<Vec<u8>>,
}

/// Names everything that one answer lets the vault sign and, for a lift, everything that its
/// question was written from. That is SHA-256 of the input or, with more documents, SHA-256
/// over the digests of all of them: the input, the statement about the second key, and the
/// record and payload of each deny. A statement and denies never come together, so the number
/// of digests tells which of them they are.
fn question_digest(
    input: &[u8],
    tap_statement: Option<&[u8]>,
    denies: &[LiftedDocuments],
) -> [u8; 32] {
    let input = Sha256::digest(input);
    if tap_statement.is_none() && denies.is_empty() {
        return input.into();
    }
    let mut all = Sha256::new();
    all.update(input);
    let denies = denies
        .iter()
        .flat_map(|deny| [deny.record.as_slice(), &deny.payload]);
    for document in tap_statement.into_iter().chain(denies) {
        all.update(Sha256::digest(document));
    }
    all.finalize().into()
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
    "From now on, everyday permissions need only a press, without this check.";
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

    /// The input and the statement about the second key, if they and the denies are what the
    /// question was written for.
    pub(super) fn confirmed(&self) -> Option<(&[u8], Option<&[u8]>)> {
        let texts = (self.input.as_slice(), self.tap_statement.as_deref());
        let digest = question_digest(texts.0, texts.1, &self.denies);
        (digest == self.question_digest).then_some(texts)
    }

    #[cfg(test)]
    pub(super) fn denies_for_test(&mut self) -> &mut Vec<LiftedDocuments> {
        &mut self.denies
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
    /// Expose the real approval label cleaning rule for cross-crate display safety tests.
    #[cfg(feature = "test-support")]
    pub fn clean_approval_label_for_test(label: &str) -> String {
        clean_label(label)
    }

    /// Read `text` completely for the key that is to sign it.
    ///
    /// For a single valid v3 elsewhere-delete envelope this compatible entry point asks
    /// without a computer display label, showing the full target id alone; callers that
    /// looked up the target's roster use [`Self::read_approver_text_with_computer_names`].
    pub fn read_approver_text(
        &self,
        reader: &Reader<'_>,
        text: &ApprovalText,
    ) -> Result<Result<SignableText, TextNotSignable>, StoreOpError> {
        self.read_approver_text_inner(reader, text, ComputerLabels::Absent)
    }

    /// Read `text` for signing with the target computer's display label selected from a
    /// raw `callosum.computers_read` reply (`None` when the lookup failed or timed out,
    /// which gives the full target id alone). `display_safe` is the daemon's display
    /// character check. Only a v3 item's decoded `secret.computer` selects a label, and
    /// the final `SignableText` signs the same validated envelope bytes. v1 and v2 texts
    /// render identically to [`Self::read_approver_text`] and ignore the roster.
    pub fn read_approver_text_with_computer_names(
        &self,
        reader: &Reader<'_>,
        text: &ApprovalText,
        computers_reply: Option<&Value>,
        display_safe: fn(char) -> bool,
    ) -> Result<Result<SignableText, TextNotSignable>, StoreOpError> {
        self.read_approver_text_inner(
            reader,
            text,
            ComputerLabels::Roster {
                reply: computers_reply,
                display_safe,
            },
        )
    }

    /// Before fetching computer names, classify `text` without holding a store lock or
    /// calling any network route:
    /// - `Ok(None)`: no statement carries the v3 tag; the caller uses its normal path and
    ///   does no computer name lookup.
    /// - `Ok(Some((target_computer, cutoff_ms)))`: a valid single v3 elsewhere-delete
    ///   envelope before its approval cutoff (the earlier of the request's expiry and the
    ///   first millisecond after the envelope's issue window). The target id comes only
    ///   from the strictly decoded statement. A lookup that runs must not pass `cutoff_ms`.
    /// - `Err(TextNotSignable)`: a mixed or multiple v3 envelope, a malformed v3 envelope,
    ///   or a request already at or after its cutoff. Refuse without a lookup or prompt.
    pub fn approver_text_computer_lookup(
        &self,
        reader: &Reader<'_>,
        text: &ApprovalText,
    ) -> Result<Option<(String, i64)>, TextNotSignable> {
        let v3_count = text
            .statements
            .iter()
            .filter(|bytes| statement_has_v3_tag(bytes))
            .count();
        if v3_count == 0 {
            return Ok(None);
        }
        let head: Value =
            serde_json::from_slice(&text.input).map_err(|_| TextNotSignable::default())?;
        if head.get("kind").is_some()
            || head.get("v").and_then(Value::as_str) != Some("ck-secret-use-envelope/v1")
            || v3_count != 1
        {
            return Err(TextNotSignable::default());
        }
        let (statement, cutoff) =
            validate_v3_envelope_for_signing(reader.fingerprint, reader.now_ms, text)
                .map_err(|_| TextNotSignable::default())?;
        Ok(Some((statement.computer().to_owned(), cutoff)))
    }

    fn read_approver_text_inner(
        &self,
        reader: &Reader<'_>,
        text: &ApprovalText,
        computer_labels: ComputerLabels<'_>,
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
        let denies = text.denies.as_deref().unwrap_or_default();
        let approves_tap_key =
            text.tap_statement.is_some() || known.tap_statement.as_ref() == Some(&text.input);
        Ok(
            read_question(&known, text, computer_labels).map(|question| SignableText {
                input: text.input.clone(),
                tap_statement: text.tap_statement.clone(),
                denies: denies.to_vec(),
                question,
                question_digest: question_digest(
                    &text.input,
                    text.tap_statement.as_deref(),
                    denies,
                ),
                key_fingerprint: reader.fingerprint.to_owned(),
                tap_key: tap_key.filter(|_| approves_tap_key),
            }),
        )
    }
}

#[derive(Clone, Copy)]
enum ComputerLabels<'a> {
    Absent,
    Roster {
        reply: Option<&'a Value>,
        display_safe: fn(char) -> bool,
    },
}

fn read_question(
    known: &Known<'_>,
    text: &ApprovalText,
    computer_labels: ComputerLabels<'_>,
) -> Result<String, TextNotSignable> {
    let (input, statements) = (text.input.as_slice(), text.statements.as_slice());
    let head: Value = serde_json::from_slice(input).map_err(|_| Unreadable)?;
    need(text.tap_statement.is_none() || text.tap_statement == known.tap_statement)?;
    let kind = head.get("kind").and_then(Value::as_str);
    need(text.denies.is_none() || kind == Some("fleet-signature/v1"))?;
    // A v3 statement may only stand alone in a secret delete envelope. Check before any
    // name callback or per-item handling so mixed and multiple v3 texts never prompt.
    let v3_count = statements
        .iter()
        .filter(|bytes| statement_has_v3_tag(bytes))
        .count();
    if v3_count > 0 {
        need(
            head.get("kind").is_none()
                && head.get("v").and_then(Value::as_str) == Some("ck-secret-use-envelope/v1")
                && v3_count == 1
                && statements.len() == 1,
        )?;
    }
    match kind {
        Some("fleet-signature/v1") => {
            need(statements.len() == 1 && text.envelope.is_none())?;
            if let Some(denies) = &text.denies {
                return lift_question(known, text, &statements[0], denies);
            }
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
            if v3_count > 0 {
                let (statement, _) =
                    validate_v3_envelope_for_signing(known.fingerprint, known.now_ms, text)?;
                let label = match computer_labels {
                    ComputerLabels::Absent => None,
                    ComputerLabels::Roster {
                        reply,
                        display_safe,
                    } => reply.and_then(|roster| {
                        select_elsewhere_label(statement.computer(), None, roster, display_safe)
                    }),
                };
                Ok(elsewhere_delete_question(
                    statement.name(),
                    statement.computer(),
                    label.as_ref(),
                ))
            } else {
                let card = secret_envelope(known, input, statements)?;
                compose(with_number(card.first, card.count, "requests"))
            }
        }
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

/// Validate a single v3 elsewhere-delete envelope and statement for `approver.sign` and
/// return the decoded statement with its approval cutoff (the earlier of the request's
/// expiry and the first millisecond after the envelope's issue window).
fn validate_v3_envelope_for_signing(
    fingerprint: &str,
    now_ms: u64,
    text: &ApprovalText,
) -> Read<(agent_secret::DeleteStatementV3, i64)> {
    need(
        text.payloads.is_none()
            && text.envelope.is_none()
            && text.tap_statement.is_none()
            && text.denies.is_none(),
    )?;
    let [statement_bytes] = text.statements.as_slice() else {
        return Err(Unreadable);
    };
    need(statement_has_v3_tag(statement_bytes))?;
    let envelope =
        ApprovalEnvelope::parse_canonical(&text.input, fingerprint).map_err(|_| Unreadable)?;
    let [item] = envelope.items.as_slice() else {
        return Err(Unreadable);
    };
    need(envelope.decision == "delete" && envelope.duration == "none")?;
    not_from_the_future(now_ms, envelope.issued_at_ms)?;
    need(sha256_hex_of_bytes(statement_bytes) == item.statement_sha256)?;
    let statement =
        agent_secret::DeleteStatementV3::decode(statement_bytes).map_err(|_| Unreadable)?;
    need(statement.request_id() == item.request_id)?;
    need(envelope.grant_expires_at_ms == statement.request_expires_at_ms() as u64)?;
    let issued = envelope.issued_at_ms as i64;
    // Same issue-time bounds as preview: issued before expiry, and `now` before the cutoff.
    need(issued < statement.request_expires_at_ms())?;
    let cutoff = approval_cutoff_ms(envelope.issued_at_ms, [statement.request_expires_at_ms()]);
    need(i64::try_from(now_ms).is_ok_and(|now| now < cutoff))?;
    Ok((statement, cutoff))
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
        "permanent" => " until you revoke it",
        _ => return Err(Unreadable),
    })
}

fn until(known: &Known<'_>, expires_at_ms: Option<i64>) -> Read<String> {
    let Some(at) = expires_at_ms else {
        return Ok(" until you revoke it".into());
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
            if with_tap_key {
                parts.push(words("."));
            }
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
    let decision = record.payload.decision();
    let sign_in = row.subject().kind == SubjectKind::Secret
        && row
            .actions()
            .iter()
            .any(|action| action.id == SECRET_ACTIONS.sign_in.id);
    let subject = if sign_in {
        // Only a permission to use the login, new or kept, has words for this.
        need(matches!(decision, Decision::Use | Decision::KeepExisting))?;
        let destination = row.subject().destination.as_ref().ok_or(Unreadable)?;
        let scope = scope_from_use(destination.kind.as_str(), &destination.r#use);
        login_parts(&scope.ok_or(Unreadable)?, &row.subject().id)
    } else {
        subject_parts(known, row.subject())?
    };
    let mut parts = match decision {
        Decision::Use => vec![words("Allow ")],
        Decision::Install | Decision::InstallAndUse => vec![words("Install ")],
        Decision::KeepExisting => vec![words("Let ")],
    };
    match decision {
        Decision::Use => {
            parts.extend(holder);
            parts.push(words(if sign_in {
                " to sign in to "
            } else {
                " to use "
            }));
            parts.extend(subject);
        }
        Decision::KeepExisting => {
            parts.extend(holder);
            parts.push(words(if sign_in {
                " keep signing in to "
            } else {
                " keep using "
            }));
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
    parts.extend(on_computers(known, &record.computers));
    parts.push(words(until(known, record.payload.expires_at_ms())?));
    Ok(parts)
}

/// Nothing for this computer alone, which is where the person reads the question.
fn on_computers(known: &Known<'_>, computers: &[String]) -> Vec<Part> {
    match computers {
        [own] if own == known.machine => Vec::new(),
        [other] => vec![
            words(" on the computer "),
            name(short_computer(other).to_owned()),
        ],
        all => vec![words(format!(" on {} computers", all.len()))],
    }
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
    let mut parts = named_subject(known, subject.kind, &subject.id);
    if let Some(destination) = &subject.destination {
        parts.extend(destination_parts(destination)?);
    }
    Ok(parts)
}

fn named_subject(known: &Known<'_>, kind: SubjectKind, id: &str) -> Vec<Part> {
    match kind {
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
    }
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

/// The websites come before the name, because they are what the person knows.
fn login_parts(scope: &SecretScope, id: &str) -> Vec<Part> {
    vec![
        Destination(agent_secret::joined_with_and(scope.sites())),
        words(" with the secret "),
        name(id),
    ]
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
        ResourceKind::Email => vec![words(" for email with "), served_place(resource)],
        ResourceKind::Website => vec![words(" on "), served_place(resource)],
    }
}

/// The library's own text for an email or website key, such as "anyone at example.com".
fn served_place(resource: &Resource) -> Part {
    let text = resource_label(resource.kind, &resource.key);
    name(text.unwrap_or_else(|| resource.key.clone()))
}

// ---- a lasting "Don't allow" that is taken back ----------------------------------------

/// Read a `fleet-deny-lift/v1` record and every deny it ends. The question comes from the
/// payloads of those denies, because the lift itself says only which records it ends.
fn lift_question(
    known: &Known<'_>,
    text: &ApprovalText,
    statement: &[u8],
    denies: &[LiftedDocuments],
) -> Result<String, TextNotSignable> {
    need(text.payloads.is_none() && text.tap_statement.is_none())?;
    let record = Record::decode(statement).map_err(|_| Unreadable)?;
    let signer = Signer::Device {
        fingerprint: known.fingerprint.to_owned(),
    };
    need(signing_input(&record, &signer) == text.input)?;
    let Record::DenyLift(lift) = record else {
        return Err(Unreadable.into());
    };
    not_from_the_future(known.now_ms, lift.issued_at_ms)?;
    need(denies.len() == lift.lifts.len())?;
    let mut payloads = Vec::new();
    for (index, (named, documents)) in lift.lifts.iter().zip(denies).enumerate() {
        let read = lifted_deny(&lift, named, documents);
        payloads.push(read.map_err(|fault| fault.at(FaultyPart::Record(index)))?);
    }
    let rows: Vec<_> = payloads.iter().flat_map(DenyPayload::rows).collect();
    let first = rows.first().ok_or(Unreadable)?;
    let ask = |labels: usize| -> Read<Vec<Part>> {
        let mut parts = vec![words("Allow again: ")];
        parts.extend(allowed_again(known, first, labels)?);
        parts.extend(match &lift.computers {
            Computers::Fleet => vec![words(" on all your computers")],
            Computers::Listed(computers) => on_computers(known, computers),
        });
        Ok(parts)
    };
    // As many of the forbidden actions as fit while everything else stays whole, but one at
    // least. After that the names are shortened, and at last the number stands there only once.
    for labels in (2..=first.actions().map_or(0, <[_]>::len)).rev() {
        let parts = with_number(ask(labels)?, rows.len(), "permissions");
        if fits_whole(&parts, "") {
            return Ok(compose(parts)?);
        }
    }
    let full = compose(with_number(ask(1)?, rows.len(), "permissions"));
    Ok(full.or_else(|_| {
        need(rows.len() > 1)?;
        let mut short = ask(1)?;
        short.push(words(format!(", and {} more.", rows.len() - 1)));
        compose(short)
    })?)
}

/// The payload of one deny, if the lift ends exactly this deny.
///
/// The module that enforces a deny is its issuer, and it takes only a lift for the same fleet
/// and issuer that isn't dated before the deny. A lift is sent to the computers that it names
/// itself. If those aren't the deny's, the deny goes on counting somewhere, or a computer
/// waits for a deny that never comes.
fn lifted_deny(
    lift: &DenyLift,
    named: &LiftedDeny,
    documents: &LiftedDocuments,
) -> Read<DenyPayload> {
    need(sha256_hex_of_bytes(&documents.record) == named.deny_digest)?;
    let Ok(Record::Deny(deny)) = Record::decode(&documents.record) else {
        return Err(Unreadable);
    };
    need(deny.id == named.deny_id)?;
    need(deny.fleet_id == lift.fleet_id && deny.issuer == lift.issuer)?;
    need(deny.computers == lift.computers)?;
    need(deny.issued_at_ms <= lift.issued_at_ms)?;
    let computers = match deny.computers {
        Computers::Fleet => DenyComputers::Fleet,
        Computers::Listed(ids) => DenyComputers::Listed(ids),
    };
    let facts = DenyRecordFacts {
        id: &deny.id,
        issuer: &deny.issuer,
        computers: &computers,
        payload_digest: &deny.payload_digest,
    };
    DenyPayload::decode(&documents.payload, facts).map_err(|_| Unreadable)
}

/// What `render_deny` says that nobody may do, said as what is allowed again. `labels` is how
/// many of the row's actions to name.
fn allowed_again(known: &Known<'_>, row: &DenyRow, labels: usize) -> Read<Vec<Part>> {
    let mut parts = match row.holder() {
        DenyHolder::Agent { agent_id } => known.fonso(agent_id),
        DenyHolder::Project { project_root } => {
            vec![words("every Fonso in the project "), name(project_root)]
        }
        DenyHolder::EveryAgent => vec![words("every Fonso")],
    };
    parts.push(words(" may "));
    let subject = row.subject();
    // The library has one fixed name for the built-in browser, and leaves it out where the
    // action says enough.
    let browser = subject.kind == SubjectKind::Ability && subject.id == "browser";
    let (alone, with_subject) = if browser {
        (vec![words("Browser")], Vec::new())
    } else {
        let mut with = vec![words(" with ")];
        with.extend(named_subject(known, subject.kind, &subject.id));
        (named_subject(known, subject.kind, &subject.id), with)
    };
    match (row.actions(), row.resource()) {
        (Some(actions), resource) => {
            parts.extend(action_labels(actions, labels));
            parts.extend(with_subject);
            if let Some(resource) = resource {
                parts.extend(denied_place(resource, " to ")?);
            }
        }
        (None, Some(resource)) if resource.kind == ResourceKind::Website => {
            parts.extend(denied_place_name(resource, "open ")?);
            parts.extend(with_subject);
        }
        (None, resource) => {
            parts.push(words("use "));
            parts.extend(alone);
            if let Some(resource) = resource {
                parts.extend(denied_place(resource, " for ")?);
            }
        }
    }
    Ok(parts)
}

/// The first `shown` labels, and how many more there are.
fn action_labels(actions: &[DenyAction], shown: usize) -> Vec<Part> {
    let mut labels: Vec<_> = actions
        .iter()
        .take(shown)
        .map(|action| {
            let mut letters = action.label.chars();
            let first = letters.next().into_iter().flat_map(char::to_lowercase);
            first.chain(letters).collect::<String>()
        })
        .collect();
    let more = actions.len() - labels.len();
    let last = if more == 0 && labels.len() > 1 {
        labels.pop()
    } else {
        None
    };
    let mut text = labels.join(", ");
    if let Some(last) = last {
        text = format!("{text} and {last}");
    }
    let mut parts = vec![name(text)];
    if more > 0 {
        parts.push(words(format!(" and {more} more")));
    }
    parts
}

/// The place that a deny names. `to_email` leads to an email address.
fn denied_place(resource: &Resource, to_email: &str) -> Read<Vec<Part>> {
    match resource.kind {
        ResourceKind::Email => denied_place_name(resource, to_email),
        ResourceKind::Website => denied_place_name(resource, " on "),
        _ => Ok(resource_parts(resource)),
    }
}

/// An email or website key in the words of `render_deny`. They differ from the label of a
/// permission, where "www.example.com only" would read as if nothing else were allowed. Only
/// the address or the domain can be cut, so "anyone at" and "everything below it" stay.
fn denied_place_name(resource: &Resource, leading: &str) -> Read<Vec<Part>> {
    let key = resource.key.as_str();
    let (before, place, after) = match (resource.kind, key.split_once(':')) {
        (ResourceKind::Email, None) if key == "anyone" => ("anyone", None, ""),
        (ResourceKind::Email, Some(("exact", address))) => ("", Some(address), ""),
        (ResourceKind::Email, Some(("domain", domain))) => ("anyone at ", Some(domain), ""),
        (ResourceKind::Website, None) if key == "public" => ("any public website", None, ""),
        (ResourceKind::Website, Some(("domain", domain))) => {
            ("", Some(domain), " and everything below it")
        }
        // A refused site counts for every scheme and port, so the question names its host.
        (ResourceKind::Website, Some(("site", origin))) => {
            let (_, address) = origin.split_once("://").ok_or(Unreadable)?;
            let host = address.split(':').next().unwrap_or(address);
            ("", Some(host), "")
        }
        _ => return Err(Unreadable),
    };
    let mut parts = vec![words(format!("{leading}{before}"))];
    parts.extend(place.map(name));
    parts.push(words(after));
    Ok(parts)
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

/// Read `text` completely for the second key with `fingerprint`. Nobody reads a question
/// here, so anything but one plain permission is refused.
pub(super) fn check_tap_text(
    fingerprint: &str,
    now_ms: u64,
    text: &TapText,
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
    // Whether a press is enough is the library's answer, because every guard asks it too: a
    // list of the vault's own would come to differ. For what the vault itself guards, nothing
    // is everyday, whatever the library says.
    if read.payload.issuer() == crate::contract::MODULE_ID
        || !cingulate_grant::everyday(&read.payload)
    {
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
            let sign_in = statement["sign_in"] == true;
            rebuilt = if statement["v"] == agent_secret::USE_STATEMENT_FLEET {
                let plain = agent_secret::fleet_approval_statement(
                    id,
                    member,
                    incarnation,
                    &call,
                    &scope,
                    expiry,
                )
                .ok()?;
                if sign_in {
                    agent_secret::statement_with_sign_in(plain).ok()?
                } else {
                    plain
                }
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
            if sign_in {
                parts.push(words(" to sign in to "));
                parts.extend(login_parts(&scope, secret_name));
            } else {
                parts.extend([
                    words(" to use the secret "),
                    name(secret_name),
                    words(" for "),
                    Destination(targets(&scope)),
                ]);
            }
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
    SecretScope::from_use(kind, fields).ok()
}

fn split_methods(fields: &Value) -> Option<(Option<Vec<String>>, Value)> {
    let mut plain = fields.clone();
    let methods = plain.as_object_mut()?.remove("methods");
    let methods = methods.map(serde_json::from_value).transpose().ok()?;
    Some((methods, plain))
}

fn targets(scope: &SecretScope) -> String {
    match scope {
        SecretScope::ApiKey {
            host, path_prefix, ..
        } => agent_secret::shown_address(host, None, path_prefix.as_deref()),
        SecretScope::ApiKeyRules { rules, .. } => rules
            .iter()
            .map(agent_secret::SecretRule::shown)
            .collect::<Vec<_>>()
            .join(", "),
        SecretScope::SiteLogin { origin } => origin.clone(),
        SecretScope::SiteLoginOrigins { origins } => origins.join(", "),
        SecretScope::LocalProgram { .. } => "sudo".into(),
        SecretScope::ProgramsOnly => "programs only".into(),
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
    parts.push(words(" until you revoke it"));
    if let Some(member) = &read.computer {
        parts.extend(place(known, member));
    }
    compose(with_number(parts, read.grants.len(), "permissions"))
}

fn passkey_envelope(known: &Known<'_>, input: &[u8], statement: &[u8]) -> Read<String> {
    let envelope =
        passkey_phone::Envelope::from_bytes(input, known.fingerprint).map_err(|_| Unreadable)?;
    not_from_the_future(known.now_ms, envelope.issued_at_ms)?;
    need(sha256_hex_of_bytes(statement) == envelope.statement_sha256)?;
    let read = passkey_phone::Statement::from_bytes(statement).map_err(|_| Unreadable)?;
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

    fn hex(digest: [u8; 32]) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn approver_question_digest_covers_the_input_and_the_second_keys_statement() {
        // Computed with another program: SHA-256 over the two digests, the input's first.
        assert_eq!(
            hex(question_digest(b"input", Some(b"statement"), &[])),
            "79cb00e9f1ee03f4687a22c4add7246ccd329c595f8eeb8e5365c9ea29d74631"
        );
        assert_eq!(
            hex(question_digest(b"input", None, &[])),
            "c96c6d5be8d08a12e7b5cdc1b207fa6b2430974c86803d8891675e76fd992c20"
        );

        let asked = |input: &[u8], statement: Option<&[u8]>| SignableText {
            input: input.to_vec(),
            tap_statement: statement.map(<[u8]>::to_vec),
            denies: Vec::new(),
            question: String::new(),
            question_digest: question_digest(b"input", Some(b"statement"), &[]),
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

    /// The person was asked about the denies, so a change of any of them after the question
    /// leaves nothing to sign.
    #[test]
    fn approver_question_digest_covers_every_deny_that_a_lift_ends() {
        let deny = |record: &str, payload: &str| LiftedDocuments {
            record: record.as_bytes().to_vec(),
            payload: payload.as_bytes().to_vec(),
        };
        let asked = || vec![deny("record 1", "payload 1"), deny("record 2", "payload 2")];
        let digest = question_digest(b"input", None, &asked());
        // Computed with another program: SHA-256 over the five digests in this order.
        assert_eq!(
            hex(digest),
            "4d1ce084634e34d1bc896b18bb70dcf5f791a068e2b2bbe56358748e534c1006"
        );
        let text = |input: &[u8], tap_statement: Option<&[u8]>, denies| SignableText {
            input: input.to_vec(),
            tap_statement: tap_statement.map(<[u8]>::to_vec),
            denies,
            question: String::new(),
            question_digest: digest,
            key_fingerprint: String::new(),
            tap_key: None,
        };
        assert_eq!(
            text(b"input", None, asked()).confirmed(),
            Some((b"input".as_slice(), None))
        );
        let mut swapped = asked();
        swapped.swap(0, 1);
        for (why, denies) in [
            (
                "a record",
                vec![deny("other", "payload 1"), asked().remove(1)],
            ),
            (
                "a payload",
                vec![asked().remove(0), deny("record 2", "other")],
            ),
            ("the order", swapped),
            ("one less", vec![asked().remove(0)]),
            ("none", Vec::new()),
        ] {
            assert_eq!(text(b"input", None, denies).confirmed(), None, "{why}");
        }
        assert_eq!(text(b"other", None, asked()).confirmed(), None);
        assert_eq!(text(b"input", Some(b"more"), asked()).confirmed(), None);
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
