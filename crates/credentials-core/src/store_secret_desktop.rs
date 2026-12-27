//! Desktop admission and the unsigned forms of the shared approval envelopes.
use super::delete_elsewhere::ElsewhereDeleteTarget;
use super::fonso_label::named_fonso;
use super::*;
use crate::agent_secret::{
    verify_approval_signature, ApprovalEnvelope, SecretError, SECRET_ISSUE_SKEW_LIMIT_MS,
};
use crate::federation::{is_lower_hex_16_bytes, valid_member_id};
use serde_json::{json, Value};

#[path = "store_secret_batch.rs"]
mod batch;
pub use batch::{DesktopApprovalBatch, DesktopBatchCheck, DesktopBatchItem};

/// No computer owns this fingerprint. A vault that was ever approved without a device key
/// may still hold rows and recorded replies that name it, so a computer that reports it as
/// its own must not answer for them.
const RESERVED_FINGERPRINT: &str = "00000000000000000000000000000000";

pub(in crate::store) enum ApprovalAuthority<'a> {
    Paired {
        class: crate::federation::ApproverClass,
        public_key: &'a [u8],
        signature: &'a [u8],
    },
    DesktopConfirmed {
        computer: &'a str,
    },
    /// A paired phone or Desktop answering a vault in `"fleet"` mode. The envelope names
    /// its signing key in `device_fingerprint`; the commit looks that key up in the fleet
    /// key book and checks `signature` only after the envelope-wide checks, so this
    /// authority parses the envelope without verifying it.
    FleetDevice {
        class: crate::federation::ApproverClass,
        signature: FleetSignature<'a>,
    },
    /// The trusted desktop app on this computer, which already asked the person about the
    /// whole card and signed it. Checked like [`Self::FleetDevice`], but only the approval
    /// key of this computer counts.
    ThisComputer {
        computer: &'a str,
        signature: FleetSignature<'a>,
    },
}

/// What a device in `"fleet"` mode signed: the envelope alone, or a list of digests that
/// holds the envelope's digest, for a card with several signed things.
#[derive(Clone, Copy)]
pub(in crate::store) struct FleetSignature<'a> {
    pub signature: &'a [u8],
    pub digests: Option<&'a [String]>,
    /// Whether the signer must be this computer's own approval key.
    pub this_computer: bool,
}

impl FleetSignature<'_> {
    /// Whether the key that `fingerprint` names made this signature for the envelope in
    /// `bytes`. A list signature counts only with its list, and the other way round.
    pub(super) fn verifies(&self, bytes: &[u8], fingerprint: &str, public_key: &[u8]) -> bool {
        match self.digests {
            None => verify_approval_signature(bytes, self.signature, public_key).is_ok(),
            Some(digests) => {
                let signer = cortexkit_fleet_records::Signer::Device {
                    fingerprint: fingerprint.to_owned(),
                };
                cortexkit_fleet_records::verify_list(
                    digests,
                    &sha256_hex_of_bytes(bytes),
                    &signer,
                    self.signature,
                    public_key,
                )
                .is_ok()
            }
        }
    }
}

impl ApprovalAuthority<'_> {
    pub(in crate::store) fn secret(
        &self,
        bytes: &[u8],
        fingerprint: &str,
    ) -> Result<ApprovalEnvelope, SecretError> {
        match self {
            Self::Paired {
                public_key,
                signature,
                ..
            } => ApprovalEnvelope::verify(bytes, signature, public_key, fingerprint),
            Self::DesktopConfirmed { .. } => ApprovalEnvelope::parse_canonical(bytes, fingerprint),
            Self::FleetDevice { .. } | Self::ThisComputer { .. } => parse_as_named(bytes),
        }
    }

    pub(in crate::store) fn actor(&self, fingerprint: &str) -> String {
        match self {
            Self::Paired { class, .. } | Self::FleetDevice { class, .. } => {
                class.route_id(fingerprint)
            }
            Self::DesktopConfirmed { computer } => format!("desktop_confirmed:{computer}"),
            Self::ThisComputer { computer, .. } => format!("desktop_signed:{computer}"),
        }
    }
}

/// Parse an envelope for whichever device it names. The caller still has to check that
/// device's signature.
fn parse_as_named(bytes: &[u8]) -> Result<ApprovalEnvelope, SecretError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| SecretError::ApprovalInvalid)?;
    let signer = value["device_fingerprint"]
        .as_str()
        .ok_or(SecretError::ApprovalInvalid)?;
    ApprovalEnvelope::parse_canonical(bytes, signer)
}

#[derive(Clone, Copy)]
pub enum DesktopApprovalOp {
    Secret,
    Access,
    Delete,
}

impl DesktopApprovalOp {
    fn applied(self, reply: &Value) -> bool {
        match self {
            Self::Secret | Self::Delete => reply["results"].as_array().is_some_and(|items| {
                !items.is_empty() && items.iter().all(|item| item["outcome"] == "granted")
            }),
            Self::Access => reply["state"] == "approved",
        }
    }
}

pub enum DesktopApprovalCheck {
    Reply(Value),
    Confirm(DesktopApproval),
}

/// A `secret.approve` that the trusted desktop app on this computer signed itself, as part
/// of a list.
pub struct SignedDesktopApproval {
    pub envelope: Vec<u8>,
    pub signature: Vec<u8>,
    pub digests: Vec<String>,
    pub card_ref: Option<String>,
}

/// A checked request, tied to the computer and the summary that was shown.
pub struct DesktopApproval {
    op: DesktopApprovalOp,
    bytes: Vec<u8>,
    card_ref: Option<String>,
    computer: String,
    summary: String,
    card: Option<Box<SecretCard>>,
    late_from_ms: i64,
}

fn same_elsewhere_target(
    left: Option<&ElsewhereDeleteTarget>,
    right: Option<&ElsewhereDeleteTarget>,
) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left.same_review(right),
        (None, None) => true,
        _ => false,
    }
}

impl DesktopApproval {
    /// The first millisecond at which [`EncryptedStore::commit_desktop_approval`] refuses
    /// this answer as late. Whoever still asks the person then asks for nothing.
    pub fn late_from_ms(&self) -> i64 {
        self.late_from_ms
    }

    /// The sentence that describes the stored request: for an elsewhere delete, the
    /// canonical summary with the full target id and no display label.
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// The exact `secret.computer` target id when this plan is a v3 elsewhere delete.
    /// Never the serving vault (`member_id`), a sync writer or a display label.
    pub fn elsewhere_computer(&self) -> Option<&str> {
        self.elsewhere_target().map(ElsewhereDeleteTarget::computer)
    }

    pub(in crate::store) fn elsewhere_target(&self) -> Option<&ElsewhereDeleteTarget> {
        self.card.as_ref()?.elsewhere.as_ref()
    }

    /// The id of the Fonso that the sentence speaks of, if it speaks of one.
    pub fn fonso(&self) -> Option<&str> {
        self.card.as_ref()?.fonso()
    }

    /// The same sentence with the name that `fonso_name` knows for the Fonso's id. A name
    /// that isn't fit for the sentence is left out, so the answer needs no check.
    pub fn question(&self, fonso_name: &dyn Fn(&str) -> Option<String>) -> String {
        match &self.card {
            Some(card) => card.sentence(fonso_name),
            None => self.summary.clone(),
        }
    }

    /// The question to put to the person for this checked plan. For a v3 elsewhere delete,
    /// `computers_reply` is the raw `callosum.computers_read` reply (`None` when the lookup
    /// failed or timed out, giving the full target id alone) and `display_safe` is the
    /// daemon's display character check. The chosen label decorates the snapshot for this
    /// confirmation only; [`Self::summary`] and the target stay label-free. Other plans
    /// render exactly as [`Self::question`].
    pub fn question_with_computer_label(
        &self,
        fonso_name: &dyn Fn(&str) -> Option<String>,
        computers_reply: Option<&Value>,
        display_safe: fn(char) -> bool,
    ) -> String {
        match self.elsewhere_target() {
            Some(target) => {
                let label = computers_reply.and_then(|roster| {
                    select_elsewhere_label(
                        target.computer(),
                        Some(target.machine()),
                        roster,
                        display_safe,
                    )
                });
                elsewhere_delete_question(target.name(), target.computer(), label.as_ref())
            }
            None => self.question(fonso_name),
        }
    }
}

pub(in crate::store) enum DesktopPreview {
    Reply(Value),
    Replay(Value),
    Summary {
        text: String,
        /// What the text says, for the saved secrets of a card.
        card: Option<SecretCard>,
    },
    AccessSummary {
        text: String,
        name: String,
    },
}

impl DesktopPreview {
    pub(in crate::store) fn summary(text: String) -> Self {
        Self::Summary { text, card: None }
    }

    pub(in crate::store) fn into_reply(self) -> Result<Value, SecretError> {
        match self {
            Self::Reply(reply) | Self::Replay(reply) => Ok(reply),
            Self::Summary { .. } | Self::AccessSummary { .. } => Err(SecretError::StoreError),
        }
    }
}

fn desktop_fingerprint(computer: &str) -> Result<&str, SecretError> {
    computer
        .strip_prefix(crate::federation::MEMBER_ID_PREFIX)
        .filter(|fp| *fp != RESERVED_FINGERPRINT)
        .ok_or(SecretError::SecretSetupIncomplete)
}

/// The first millisecond at which the previews refuse the answer in `bytes` as late: the
/// answer has got too old, or one of the requests that it answers has ended.
fn late_from_ms(
    conn: &rusqlite::Connection,
    op: DesktopApprovalOp,
    computer: &str,
    bytes: &[u8],
) -> rusqlite::Result<Result<i64, SecretError>> {
    use crate::store::access_approval;
    let read = || -> Result<_, SecretError> {
        let route = desktop_fingerprint(computer)?;
        Ok(match op {
            DesktopApprovalOp::Secret | DesktopApprovalOp::Delete => {
                let envelope = ApprovalEnvelope::parse_canonical(bytes, route)?;
                let expiries = super::approval::request_expiries(conn, &envelope);
                (envelope.issued_at_ms, expiries)
            }
            DesktopApprovalOp::Access => {
                let envelope = access_approval::parse_desktop_access_envelope(bytes, route)?;
                let expiry = access_approval::access_request_expiry(conn, &envelope.request_id);
                (envelope.issued_at_ms, expiry.map(Vec::from_iter))
            }
        })
    };
    let (issued_at_ms, expiries) = match read() {
        Ok(read) => read,
        Err(error) => return Ok(Err(error)),
    };
    Ok(Ok(approval_cutoff_ms(issued_at_ms, expiries?)))
}

/// An answer still counts through `issued_at_ms + SECRET_ISSUE_SKEW_LIMIT_MS`, but not
/// at the expiry of any request it answers.
pub(in crate::store) fn approval_cutoff_ms(
    issued_at_ms: u64,
    expiries: impl IntoIterator<Item = i64>,
) -> i64 {
    let too_old_from = (issued_at_ms as i64).saturating_add(SECRET_ISSUE_SKEW_LIMIT_MS + 1);
    expiries.into_iter().fold(too_old_from, i64::min)
}

fn secret_desktop_confirm_enabled(conn: &rusqlite::Connection) -> bool {
    phone::setting_enabled(conn, phone::DESKTOP_CONFIRM_SETTING)
}

fn desktop_approval_hint(conn: &rusqlite::Connection) -> Result<Value, SecretError> {
    let confirm = secret_desktop_confirm_enabled(conn);
    let computer = phone::self_member(conn);
    let (mode, fingerprint) = if confirm {
        let fingerprint = match computer {
            Ok(ref computer) => desktop_fingerprint(computer),
            Err(error) => Err(error),
        };
        match fingerprint {
            Ok(fingerprint) => ("confirm", Some(fingerprint)),
            Err(SecretError::SecretSetupIncomplete) => ("off", None),
            Err(error) => return Err(error),
        }
    } else {
        ("off", None)
    };
    Ok(json!({"mode":mode,"device_fingerprint":fingerprint}))
}

fn desktop_computer(
    conn: &rusqlite::Connection,
    op: DesktopApprovalOp,
    bytes: &[u8],
    signed: bool,
    now: i64,
) -> Result<String, Result<Value, SecretError>> {
    if !secret_desktop_confirm_enabled(conn) {
        return Err(Err(SecretError::NotFound));
    }
    // Entry grants reside on this computer, even when its agent secrets live elsewhere.
    // Other envelopes are refused locally before validation; the reply names the secrets home.
    let role = operator::serving_home_role_conn(conn);
    if matches!(op, DesktopApprovalOp::Secret)
        && matches!(role, operator::SecretHomeRole::Remote { .. })
    {
        let computer = phone::self_member(conn).map_err(Err)?;
        if let Ok(route) = desktop_fingerprint(&computer) {
            let envelope = if signed {
                parse_as_named(bytes)
            } else {
                ApprovalEnvelope::parse_canonical(bytes, route)
            };
            // An answered request's row goes when the next request is filed. Its kept reply
            // still shows that this computer took the answer.
            let answered_here = |envelope: &ApprovalEnvelope| -> rusqlite::Result<bool> {
                Ok(
                    super::entry_approval::has_single_entry_request(conn, envelope)?
                        || super::approval::kept_reply(conn, bytes, route, now)?.is_some(),
                )
            };
            if let Ok(envelope) = envelope {
                if answered_here(&envelope).map_err(|_| Err(SecretError::StoreError))? {
                    return Ok(computer);
                }
            }
        }
    }
    if matches!(
        role,
        operator::SecretHomeRole::Remote { .. } | operator::SecretHomeRole::StoreError
    ) {
        if let Some(refusal) = role.phone_deposit_refusal() {
            return Err(refusal);
        }
    }
    let computer = phone::self_member(conn).map_err(Err)?;
    if let Some(refusal) = role.phone_deposit_refusal() {
        return Err(refusal);
    }
    Ok(computer)
}

/// Who asks for the use of a secret, as the stored request says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::store) enum Asker {
    /// A Fonso's whole id.
    Fonso(String),
    /// The owner of a request that names no Fonso.
    Owner(String),
}

impl Asker {
    pub(in crate::store) fn new(agent_id: Option<&str>, owner: &str) -> Self {
        match agent_id {
            Some(id) => Self::Fonso(id.to_owned()),
            None => Self::Owner(owner.strip_prefix("reserved:").unwrap_or(owner).to_owned()),
        }
    }

    /// The part of the sentence that may be shortened, and the part after it that may not.
    fn shown(&self, fonso_name: &dyn Fn(&str) -> Option<String>) -> (String, String) {
        let id = match self {
            Self::Fonso(id) => id,
            Self::Owner(owner) => return (owner.clone(), String::new()),
        };
        match fonso_name(id).and_then(|name| named_fonso(id, &name)) {
            Some(fonso) => (fonso.name, fonso.id_end),
            None => (id.clone(), String::new()),
        }
    }
}

/// The saved secrets that one card asks for, and for how long. A v3 elsewhere delete has
/// a typed target instead of items, so it never counts local grants for a same-named
/// password on this computer.
pub(in crate::store) struct SecretCard {
    pub(super) items: Vec<DesktopSecretItem>,
    pub(super) duration: String,
    pub(super) elsewhere: Option<ElsewhereDeleteTarget>,
}

impl SecretCard {
    pub(super) fn sentence(&self, fonso_name: &dyn Fn(&str) -> Option<String>) -> String {
        if let Some(target) = &self.elsewhere {
            return elsewhere_delete_question(target.name(), target.computer(), None);
        }
        secret_summary(&self.items, &self.duration, fonso_name)
    }

    /// The Fonso that the sentence shows. With several askers it shows only their number.
    fn fonso(&self) -> Option<&str> {
        let mut askers = self.items.iter().map(|item| match item {
            DesktopSecretItem::Use {
                who: Asker::Fonso(id),
                ..
            } => Some(id.as_str()),
            _ => None,
        });
        let first = askers.next()??;
        askers.all(|asker| asker == Some(first)).then_some(first)
    }
}

pub(super) enum DesktopSecretItem {
    Use {
        name: String,
        who: Asker,
        /// Whether the permission also covers the workers of `who`.
        workers: bool,
        /// The websites where it also covers pressing the sign-in button; usually none.
        sign_in_sites: Vec<String>,
    },
    Flow {
        name: String,
        flow: String,
    },
    Delete {
        name: String,
        grants: i64,
        all_computers: bool,
    },
}

fn secret_summary(
    items: &[DesktopSecretItem],
    duration: &str,
    fonso_name: &dyn Fn(&str) -> Option<String>,
) -> String {
    use DesktopSecretItem::{Delete, Flow, Use};
    match items {
        [Use {
            name,
            who,
            workers,
            sign_in_sites,
        }] => {
            let duration = match duration {
                "once" => " once.",
                "hour" => " for an hour.",
                "session" => " for a day.",
                "permanent" => " until you revoke it.",
                _ => unreachable!("checked secret approval duration"),
            };
            let workers = if *workers { " and its workers" } else { "" };
            let (who, id_end) = who.shown(fonso_name);
            if sign_in_sites.is_empty() {
                let use_it = format!("{id_end}{workers} to use the secret ");
                return summary(&["Allow ", &use_it, duration], &[&who, name]);
            }
            let sign_in = format!("{id_end}{workers} to sign in to ");
            let literals: [&str; 4] = ["Allow ", &sign_in, " with the secret ", duration];
            let sites = agent_secret::joined_with_and(sign_in_sites);
            if sign_in_sites.len() == 1 || fits_whole(&literals, &[&who, &sites, name]) {
                return summary(&literals, &[&who, &sites, name]);
            }
            // Better the number of websites than a list that ends in the middle.
            let sites = format!("{} websites", sign_in_sites.len());
            summary(&literals, &[&who, &sites, name])
        }
        [Flow { name, flow }] => summary(
            &["Allow the automation ", " to use the secret ", "."],
            &[flow, name],
        ),
        [Delete {
            name,
            grants,
            all_computers,
        }] => summary(
            &[
                "Delete the secret ",
                &format!(
                    "{} and its {grants} grants.",
                    if *all_computers {
                        " on all your computers"
                    } else {
                        ""
                    }
                ),
            ],
            &[name],
        ),
        items if matches!(items.first(), Some(Use { .. } | Flow { .. })) => {
            uses_summary(items, duration, fonso_name)
        }
        items => {
            let mut seen = std::collections::HashSet::new();
            let mut grants = 0;
            let mut names = Vec::new();
            for item in items {
                let (name, count) = match item {
                    Use { name, .. } | Flow { name, .. } => (name, 0),
                    Delete { name, grants, .. } => (name, *grants),
                };
                if seen.insert(name) {
                    grants += count;
                    names.push(name.as_str());
                }
            }
            let prefix = if items.iter().any(|item| {
                matches!(
                    item,
                    Delete {
                        all_computers: true,
                        ..
                    }
                )
            }) {
                format!("Delete {} secrets and their {grants} grants, including synced values on all your computers: ", names.len())
            } else {
                format!("Delete {} secrets and their {grants} grants: ", names.len())
            };
            summary(&[&prefix, ""], &[&names.join(", ")])
        }
    }
}

/// The sentence for several requests. The person sees no other text that the app can't
/// choose, so it says who gets the secrets, how many there are and for how long, also when
/// the names don't fit.
fn uses_summary(
    items: &[DesktopSecretItem],
    duration: &str,
    fonso_name: &dyn Fn(&str) -> Option<String>,
) -> String {
    use DesktopSecretItem::{Delete, Flow, Use};
    let mut askers = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    let mut logins: Vec<&str> = Vec::new();
    let mut all_sign_in = true;
    for item in items {
        let (asker, name, signs_in) = match item {
            Use {
                name,
                who,
                workers,
                sign_in_sites,
            } => ((Some(who), "", *workers), name, !sign_in_sites.is_empty()),
            Flow { name, flow } => ((None, flow.as_str(), false), name, false),
            // Refused before a summary is made.
            Delete { name, .. } => ((None, "", false), name, false),
        };
        all_sign_in &= signs_in;
        if signs_in && !logins.contains(&name.as_str()) {
            logins.push(name);
        }
        if !askers.contains(&asker) {
            askers.push(asker);
        }
        if !names.contains(&name.as_str()) {
            names.push(name);
        }
    }
    let duration = match duration {
        "once" => " once",
        "hour" => " for an hour",
        "session" => " for a day",
        "permanent" => " until you revoke them",
        // An automation keeps its keys as long as its version stays.
        _ => "",
    };
    let secrets = match names.len() {
        1 => "one secret".to_owned(),
        count => format!("{count} secrets"),
    };
    let named_logins = format!(
        " and sign in with {}",
        clean_label(&agent_secret::joined_with_and(&logins))
    );
    let sign_in = match (logins.len(), all_sign_in) {
        (0, _) => ["", ""],
        (_, true) if names.len() == 1 => [" and sign in with it"; 2],
        (_, true) => [" and sign in with them"; 2],
        // The person should see which ones. The second text is for when that's too long.
        (_, false) => [
            named_logins.as_str(),
            " and sign in with the logins among them",
        ],
    };
    let names = names.join(", ");
    let count = items.len();
    let parts = |sign_in: &str| {
        let to_use = format!(" to use {secrets}{sign_in}{duration}: ");
        uses_parts(count, &askers, &to_use, &names, fonso_name)
    };
    let [first, short] = sign_in;
    let mut sentence = parts(first);
    if first != short && !fits_whole(&sentence.literals(), &sentence.labels()) {
        sentence = parts(short);
    }
    summary(&sentence.literals(), &sentence.labels())
}

/// Who asks: a Fonso or the owner of a request, or else the automation, and whether the
/// permission also covers workers.
type UseAsker<'a> = (Option<&'a Asker>, &'a str, bool);

/// What [`summary`] puts together: the fixed words, and the labels between them that it may cut.
struct SentenceParts {
    literals: Vec<String>,
    labels: Vec<String>,
}

impl SentenceParts {
    fn literals(&self) -> Vec<&str> {
        self.literals.iter().map(String::as_str).collect()
    }

    fn labels(&self) -> Vec<&str> {
        self.labels.iter().map(String::as_str).collect()
    }
}

fn uses_parts(
    count: usize,
    askers: &[UseAsker<'_>],
    to_use: &str,
    names: &str,
    fonso_name: &dyn Fn(&str) -> Option<String>,
) -> SentenceParts {
    match askers {
        [(who, flow, workers)] => {
            let (kind, (who, id_end)) = match who {
                Some(who) => ("", who.shown(fonso_name)),
                None => ("the automation ", ((*flow).to_owned(), String::new())),
            };
            let workers = if *workers { " and its workers" } else { "" };
            SentenceParts {
                literals: vec![
                    format!("Approve {count} requests from {kind}"),
                    format!("{id_end}{workers}{to_use}"),
                    String::new(),
                ],
                labels: vec![who, names.to_owned()],
            }
        }
        askers => {
            let workers = match askers.iter().filter(|asker| asker.2).count() {
                0 => "",
                all if all == askers.len() => " and their workers",
                _ => ", some with their workers,",
            };
            SentenceParts {
                literals: vec![
                    format!(
                        "Approve {count} requests from {} different askers{workers}{to_use}",
                        askers.len()
                    ),
                    String::new(),
                ],
                labels: vec![names.to_owned()],
            }
        }
    }
}

pub(in crate::store) fn plugin_summary(name: &str, permissions: usize) -> String {
    summary(
        &[
            "Approve the plugin ",
            &format!(" with {permissions} permissions."),
        ],
        &[name],
    )
}

pub(in crate::store) fn access_summary(name: &str, operation: &str, selector: &str) -> String {
    summary(
        &["Give ", &format!(" {operation} access to "), "."],
        &[name, selector],
    )
}

pub(in crate::store) const MAX_OPERATOR_SUMMARY_SCALARS: usize = 200;

/// Whether [`summary`] keeps every label whole.
fn fits_whole(literals: &[&str], labels: &[&str]) -> bool {
    let scalars = literals
        .iter()
        .map(|text| text.chars().count())
        .sum::<usize>()
        + labels
            .iter()
            .map(|label| clean_label(label).chars().count())
            .sum::<usize>();
    scalars <= MAX_OPERATOR_SUMMARY_SCALARS
}

// Keep the fixed wording and suffixes intact. Allocate only the remaining scalars
// to labels, letting short labels leave their unused space to the long ones.
pub(in crate::store) fn summary(literals: &[&str], labels: &[&str]) -> String {
    let mut budget =
        MAX_OPERATOR_SUMMARY_SCALARS - literals.iter().map(|s| s.chars().count()).sum::<usize>();
    let labels: Vec<String> = labels.iter().map(|label| clean_label(label)).collect();
    let mut lengths: Vec<(usize, usize)> = labels
        .iter()
        .enumerate()
        .map(|(index, label)| (label.chars().count(), index))
        .collect();
    lengths.sort_unstable();
    let mut cutoffs = vec![(0, 0); lengths.len()];
    for (i, &(length, index)) in lengths.iter().enumerate() {
        let allowed = length.min(budget / (lengths.len() - i));
        budget -= allowed;
        cutoffs[index] = (allowed, length);
    }
    let mut result = String::new();
    for ((literal, label), (allowed, length)) in literals.iter().zip(labels).zip(cutoffs) {
        result.push_str(literal);
        if allowed < length {
            result.extend(label.chars().take(allowed - 1));
            result.push('…');
        } else {
            result.push_str(&label);
        }
    }
    result.push_str(literals.last().expect("summary suffix"));
    result
}

pub(in crate::store) fn clean_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .filter_map(|c| {
            if c.is_whitespace() {
                Some(
                    if matches!(c, '\t' | '\n' | '\r' | '\u{2028}' | '\u{2029}' | '\u{0085}')
                        || c.is_control()
                    {
                        ' '
                    } else {
                        c
                    },
                )
            } else if c.is_control()
                || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180b}'..='\u{180f}' |
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' |
            '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{e0000}'..='\u{e0fff}')
            {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "…".into()
    } else {
        cleaned.into()
    }
}

const CUT_CODE_CHARS: usize = 6;
/// Below this a cut name says too little to be a question about it.
pub(in crate::store) const MIN_CUT_NAME: usize = 16;

/// Cut a label to `allowed` scalars with a short code of the whole label, so two labels
/// that share their ends still give different questions.
pub(in crate::store) fn cut_name(text: &str, allowed: usize) -> String {
    let length = text.chars().count();
    if length <= allowed {
        return text.to_owned();
    }
    let kept = allowed - CUT_CODE_CHARS - 2;
    let tail = kept / 2;
    let head: String = text.chars().take(kept - tail).collect();
    let end: String = text.chars().skip(length - tail).collect();
    let code = crate::store::sha256_hex_of_bytes(text.as_bytes());
    format!("{head}…{}…{end}", &code[..CUT_CODE_CHARS])
}

/// A safe computer label for a v3 elsewhere-delete question, constructed only by
/// [`select_elsewhere_label`] after checking the raw roster and the daemon's display
/// predicate. Private fields keep callers from supplying an unchecked name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::store) struct ElsewhereComputerLabel {
    name: String,
    with_id: bool,
}

fn is_safe_computer_label(raw: &str, display_safe: fn(char) -> bool) -> bool {
    // `clean_label` stability also rules out every character `valid_remove_summary`
    // rejects; length alone never makes a name unsafe because only the label is cut.
    if clean_label(raw) != raw || !raw.chars().all(display_safe) {
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    !is_lower_hex_16_bytes(&lower) && !valid_member_id(&lower)
}

/// Select the optional display label for `computer` (the statement's exact
/// `secret.computer` id) from a raw `callosum.computers_read` roster.
///
/// Returns `None` (the question shows the full id alone) when `computers` is missing or not
/// an array, the reply is an error, the target has no entry in `self` or `computers` or no
/// name string, its name is unsafe, or rows for the target id conflict. `self` and
/// `computers` are searched together by fingerprint, and a target row in `self` is never
/// counted as another computer for sharing. `pinned_machine` is `Some` on the trusted
/// desktop, which also refuses a label on an entry naming another machine.
pub(in crate::store) fn select_elsewhere_label(
    computer: &str,
    pinned_machine: Option<&str>,
    roster: &Value,
    display_safe: fn(char) -> bool,
) -> Option<ElsewhereComputerLabel> {
    let target_hex = computer
        .strip_prefix(crate::federation::MEMBER_ID_PREFIX)
        .filter(|_| valid_member_id(computer))?;
    if roster.get("error").is_some_and(|error| !error.is_null()) {
        return None;
    }
    let entries = roster.get("computers")?.as_array()?;
    let self_entry = roster.get("self");
    let mut uniqueness_known = self_entry.is_some_and(Value::is_object);
    let mut first_target: Option<&Value> = None;
    let mut conflict = false;
    let mut other_names: Vec<&str> = Vec::new();
    for entry in self_entry.into_iter().chain(entries.iter()) {
        if entry.get("fingerprint").and_then(Value::as_str) == Some(target_hex) {
            match first_target {
                Some(first) => {
                    if entry.get("name") != first.get("name")
                        || entry.get("machine_id") != first.get("machine_id")
                    {
                        conflict = true;
                    }
                }
                None => first_target = Some(entry),
            }
            // A target row (including `self` when it is the target) is not another computer.
        } else if let Some(name) = entry
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
        {
            other_names.push(name);
        }
        if !entry.is_object() || entry.get("name").is_some_and(|name| !name.is_string()) {
            uniqueness_known = false;
        }
    }
    if conflict {
        return None;
    }
    let first = first_target?;
    if let Some(pinned_machine) = pinned_machine {
        if first.get("machine_id").and_then(Value::as_str) != Some(pinned_machine) {
            return None;
        }
    }
    let raw_name = first.get("name").and_then(Value::as_str)?;
    if !is_safe_computer_label(raw_name, display_safe) {
        return None;
    }
    let target_clean = clean_label(raw_name).to_lowercase();
    let shared = other_names
        .into_iter()
        .any(|name| clean_label(name).to_lowercase() == target_clean);
    Some(ElsewhereComputerLabel {
        name: raw_name.to_owned(),
        with_id: shared || !uniqueness_known,
    })
}

/// The one question both elsewhere-delete readers put to the person. The password name
/// and the full `computer` id are never cut; only the computer label may be cut with the
/// visible cut. Without a label, the full `computer` id stands alone.
pub(in crate::store) fn elsewhere_delete_question(
    password_name: &str,
    computer: &str,
    label: Option<&ElsewhereComputerLabel>,
) -> String {
    const PREFIX: &str = "Delete all synced copies of the saved password ";
    match label {
        None => format!("{PREFIX}{password_name} for {computer}?"),
        Some(label) => {
            let suffix = if label.with_id {
                format!(" ({computer})?")
            } else {
                "?".to_owned()
            };
            let fixed = PREFIX.chars().count()
                + password_name.chars().count()
                + " for ".chars().count()
                + suffix.chars().count();
            let budget = MAX_OPERATOR_SUMMARY_SCALARS.saturating_sub(fixed);
            debug_assert!(
                budget >= MIN_CUT_NAME,
                "elsewhere label budget too small: {budget}"
            );
            let shown = cut_name(&label.name, budget.max(MIN_CUT_NAME));
            format!("{PREFIX}{password_name} for {shown}{suffix}")
        }
    }
}

impl EncryptedStore {
    /// Discover the home and the configured approval path on a trusted desktop route.
    pub fn secret_desktop_home_reply(&self) -> Result<Value, SecretError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let reply = operator::secret_home_reply_conn(&read);
                Ok(reply.and_then(|mut reply| {
                    if reply.get("home").is_some() {
                        reply["desktop_approval"] = desktop_approval_hint(&read)?;
                    }
                    Ok(reply)
                }))
            })
            .map_err(|_| SecretError::StoreError)?
    }

    /// Called only on a daemon-stamped desktop route. An exact resend returns its
    /// recorded reply; otherwise return the stored request's description for the prompt.
    pub fn check_desktop_approval(
        &self,
        op: DesktopApprovalOp,
        bytes: Vec<u8>,
        card_ref: Option<String>,
        now: i64,
    ) -> Result<DesktopApprovalCheck, SecretError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let computer = match desktop_computer(&read, op, &bytes, false, now) {
                    Ok(computer) => computer,
                    Err(reply) => return Ok(reply.map(DesktopApprovalCheck::Reply)),
                };
                let (summary, card) =
                    match self.desktop_preview(&read, op, &computer, &bytes, now)? {
                        Ok(DesktopPreview::Reply(reply) | DesktopPreview::Replay(reply)) => {
                            return Ok(Ok(DesktopApprovalCheck::Reply(reply)))
                        }
                        Ok(DesktopPreview::Summary { text, card }) => (text, card.map(Box::new)),
                        Ok(DesktopPreview::AccessSummary { text, .. }) => (text, None),
                        Err(error) => return Ok(Err(error)),
                    };
                Ok(
                    late_from_ms(&read, op, &computer, &bytes)?.map(|late_from_ms| {
                        DesktopApprovalCheck::Confirm(DesktopApproval {
                            op,
                            bytes,
                            card_ref,
                            computer,
                            summary,
                            card,
                            late_from_ms,
                        })
                    }),
                )
            })
            .map_err(|_| SecretError::StoreError)?
    }

    /// The reply to an answer that nobody confirmed until [`DesktopApproval::late_from_ms`],
    /// the same that a commit gives from then on. This method only reads the store: without
    /// the person's yes nothing may be granted, also if the clock was set back meanwhile.
    pub fn refuse_late_desktop_approval(
        &self,
        plan: DesktopApproval,
        now: i64,
    ) -> Result<Value, SecretError> {
        let now = now.max(plan.late_from_ms);
        match self.check_desktop_approval(plan.op, plan.bytes, plan.card_ref, now)? {
            DesktopApprovalCheck::Reply(reply) => Ok(reply),
            DesktopApprovalCheck::Confirm(_) => Err(SecretError::ApprovalInvalid),
        }
    }

    /// Invoke only after the daemon confirmed the plan's summary on the admitted route.
    pub fn commit_desktop_approval(
        &self,
        plan: DesktopApproval,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        let result = self
            .fenced_write_or_rollback(|tx| {
                let now = clock();
                let computer = match desktop_computer(tx, plan.op, &plan.bytes, false, now) {
                    Ok(computer) => computer,
                    Err(reply) => return Ok(Err(reply)),
                };
                if computer != plan.computer {
                    return Ok(Err(Err(SecretError::ApprovalInvalid)));
                }
                match self.desktop_preview(tx, plan.op, &computer, &plan.bytes, now)? {
                    Ok(DesktopPreview::Summary {
                        text: summary,
                        card,
                    }) if summary == plan.summary
                        && same_elsewhere_target(
                            card.as_ref().and_then(|c| c.elsewhere.as_ref()),
                            plan.elsewhere_target(),
                        ) => {}
                    Ok(DesktopPreview::AccessSummary { text: summary, .. })
                        if summary == plan.summary => {}
                    Ok(DesktopPreview::Reply(reply) | DesktopPreview::Replay(reply)) => {
                        return Ok(Err(Ok(reply)))
                    }
                    Ok(DesktopPreview::Summary { .. } | DesktopPreview::AccessSummary { .. }) => {
                        return Ok(Err(Err(SecretError::ApprovalInvalid)))
                    }
                    Err(error) => return Ok(Err(Err(error))),
                }
                let reply = self.desktop_apply(tx, &plan, now)?;
                // Some phone refusals save a reply or end the card. A refused desktop
                // answer must leave the pending card and every grant as they were.
                Ok(match reply {
                    Ok(reply) if plan.op.applied(&reply) => Ok(reply),
                    refusal => Err(refusal),
                })
            })
            .map_err(|_| SecretError::StoreError)?;
        match result {
            Ok(reply) => Ok(reply),
            Err(reply) => reply,
        }
    }

    /// Commit an answer that the desktop app signed after asking the person itself, so the
    /// vault asks nothing. Called only on a daemon-stamped desktop route. `None` while
    /// desktop approvals are turned off, as for an unsigned answer.
    pub fn commit_signed_desktop_approval(
        &self,
        approval: &SignedDesktopApproval,
        clock: impl FnOnce() -> i64,
    ) -> Result<Option<Value>, SecretError> {
        self.fenced_write(|tx| {
            if !secret_desktop_confirm_enabled(tx) {
                return Ok(Ok(None));
            }
            let bytes = &approval.envelope;
            let now = clock();
            let op = DesktopApprovalOp::Secret;
            let computer = match desktop_computer(tx, op, bytes, true, now) {
                Ok(computer) => computer,
                Err(reply) => return Ok(reply.map(Some)),
            };
            let route = match desktop_fingerprint(&computer) {
                Ok(route) => route,
                Err(error) => return Ok(Err(error)),
            };
            let authority = ApprovalAuthority::ThisComputer {
                computer: &computer,
                signature: FleetSignature {
                    signature: &approval.signature,
                    digests: Some(&approval.digests),
                    this_computer: true,
                },
            };
            let card_ref = approval.card_ref.as_deref();
            let reply =
                self.secret_approval_tx(tx, route, authority, bytes, card_ref, false, now)?;
            Ok(reply.map(Some))
        })
        .map_err(|_| SecretError::StoreError)?
    }

    fn desktop_apply(
        &self,
        tx: &rusqlite::Transaction<'_>,
        plan: &DesktopApproval,
        now: i64,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        let fingerprint = match desktop_fingerprint(&plan.computer) {
            Ok(fingerprint) => fingerprint,
            Err(error) => return Ok(Err(error)),
        };
        let authority = ApprovalAuthority::DesktopConfirmed {
            computer: &plan.computer,
        };
        match plan.op {
            DesktopApprovalOp::Secret | DesktopApprovalOp::Delete => self.secret_approval_tx(
                tx,
                fingerprint,
                authority,
                &plan.bytes,
                plan.card_ref.as_deref(),
                matches!(plan.op, DesktopApprovalOp::Delete),
                now,
            ),
            DesktopApprovalOp::Access => {
                self.access_approval_tx(tx, fingerprint, authority, &plan.bytes, now)
            }
        }
    }

    fn desktop_preview(
        &self,
        tx: &rusqlite::Transaction<'_>,
        op: DesktopApprovalOp,
        computer: &str,
        bytes: &[u8],
        now: i64,
    ) -> rusqlite::Result<Result<DesktopPreview, SecretError>> {
        let fingerprint = match desktop_fingerprint(computer) {
            Ok(fingerprint) => fingerprint,
            Err(error) => return Ok(Err(error)),
        };
        let authority = ApprovalAuthority::DesktopConfirmed { computer };
        match op {
            DesktopApprovalOp::Secret | DesktopApprovalOp::Delete => self.secret_desktop_preview(
                tx,
                fingerprint,
                authority,
                bytes,
                matches!(op, DesktopApprovalOp::Delete),
                now,
            ),
            DesktopApprovalOp::Access => {
                self.access_desktop_preview(tx, fingerprint, authority, bytes, now)
            }
        }
    }

    pub fn secret_desktop_confirm_status_read_only(
        path: &std::path::Path,
    ) -> Result<String, StoreOpError> {
        phone::feature_status_read_only(path, phone::DESKTOP_CONFIRM_SETTING)
    }

    pub fn secret_desktop_confirm_enabled(&self) -> Result<bool, SecretError> {
        self.store
            .with_conn(|conn| Ok(secret_desktop_confirm_enabled(conn)))
            .map_err(|_| SecretError::StoreError)
    }

    pub fn set_secret_desktop_confirm_audited(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_desktop_confirm_audited_approved(
            enabled,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_secret_desktop_confirm_audited_approved(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_feature_audited(
            phone::DESKTOP_CONFIRM_SETTING,
            AuditOp::SecretDesktopConfirmSet,
            enabled,
            ctx,
            approval,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        clean_label, elsewhere_delete_question, secret_summary, select_elsewhere_label, Asker,
        DesktopSecretItem, FleetSignature,
    };
    use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
    use serde_json::json;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    #[test]
    fn requests_that_differ_in_who_how_many_or_how_long_have_different_sentences() {
        let uses = |name: &str, who: &str, workers| DesktopSecretItem::Use {
            name: name.into(),
            who: Asker::Owner(who.into()),
            workers,
            sign_in_sites: Vec::new(),
        };
        let flow = |name: &str, flow: &str| DesktopSecretItem::Flow {
            name: name.into(),
            flow: flow.into(),
        };
        let long = "n".repeat(300);
        let cases = [
            (vec![uses("a", "x", false)], "permanent", "Allow x to use the secret a until you revoke it."),
            (vec![uses("a", "x", true)], "permanent", "Allow x and its workers to use the secret a until you revoke it."),
            (vec![uses("a", "x", false), uses("b", "x", false)], "once", "Approve 2 requests from x to use 2 secrets once: a, b"),
            (vec![uses("a", "x", false), uses("b", "x", false)], "permanent", "Approve 2 requests from x to use 2 secrets until you revoke them: a, b"),
            (vec![uses("a", "x", true), uses("b", "x", true)], "permanent", "Approve 2 requests from x and its workers to use 2 secrets until you revoke them: a, b"),
            (vec![uses("a", "x", false), uses("a", "x", false)], "session", "Approve 2 requests from x to use one secret for a day: a"),
            (vec![uses("a", "x", false), uses("b", "y", false)], "hour", "Approve 2 requests from 2 different askers to use 2 secrets for an hour: a, b"),
            (vec![uses("a", "x", true), uses("b", "y", false)], "permanent", "Approve 2 requests from 2 different askers, some with their workers, to use 2 secrets until you revoke them: a, b"),
            (vec![uses("a", "x", true), uses("b", "y", true)], "permanent", "Approve 2 requests from 2 different askers and their workers to use 2 secrets until you revoke them: a, b"),
            (vec![flow("a", "report"), flow("b", "report")], "version", "Approve 2 requests from the automation report to use 2 secrets: a, b"),
        ];
        let mut seen = std::collections::HashSet::new();
        for (items, duration, sentence) in cases {
            assert_eq!(secret_summary(&items, duration, &|_| None), sentence);
            assert!(seen.insert(sentence));
        }
        // Long names are cut, never what the person decides about.
        let cut = secret_summary(
            &[uses(&long, &long, true), uses("b", &long, true)],
            "permanent",
            &|_| None,
        );
        assert!(cut.chars().count() <= 200, "{cut}");
        assert!(cut.starts_with("Approve 2 requests from nnn"));
        assert!(cut.contains("… and its workers to use 2 secrets until you revoke them: nnn"));
    }

    #[test]
    fn a_sentence_says_which_logins_the_answer_also_signs_in_with() {
        let item = |name: &str, sites: &[&str]| DesktopSecretItem::Use {
            name: name.into(),
            who: Asker::Owner("x".into()),
            workers: false,
            sign_in_sites: sites.iter().map(|site| (*site).into()).collect(),
        };
        let one = ["https://a.example"];
        let several = |count: usize| -> Vec<String> {
            (0..count)
                .map(|n| format!("https://{n}.site.example"))
                .collect()
        };
        let sites = |sites: &[String]| {
            item(
                "login",
                &sites.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        };
        let long = format!("login-{}", "n".repeat(120));
        let cases = [
            (
                vec![item("login", &one)],
                "once",
                "Allow x to sign in to https://a.example with the secret login once.".to_owned(),
            ),
            (
                vec![item("login", &one)],
                "session",
                "Allow x to sign in to https://a.example with the secret login for a day."
                    .to_owned(),
            ),
            (
                vec![sites(&several(2))],
                "once",
                "Allow x to sign in to https://0.site.example and https://1.site.example with \
                 the secret login once."
                    .to_owned(),
            ),
            // The list would end in the middle, so the sentence says how many there are.
            (
                vec![sites(&several(20))],
                "once",
                "Allow x to sign in to 20 websites with the secret login once.".to_owned(),
            ),
            (
                vec![item("a", &one), item("b", &one)],
                "once",
                "Approve 2 requests from x to use 2 secrets and sign in with them once: a, b"
                    .to_owned(),
            ),
            (
                vec![item("a", &one), item("a", &one)],
                "once",
                "Approve 2 requests from x to use one secret and sign in with it once: a"
                    .to_owned(),
            ),
            (
                vec![item("a", &one), item("b", &[])],
                "session",
                "Approve 2 requests from x to use 2 secrets and sign in with a for a day: a, b"
                    .to_owned(),
            ),
            (
                vec![
                    item("a", &one),
                    item("b", &one),
                    item("c", &[]),
                    item("d", &one),
                ],
                "once",
                "Approve 4 requests from x to use 4 secrets and sign in with a, b and d once: \
                 a, b, c, d"
                    .to_owned(),
            ),
        ];
        for (items, duration, sentence) in cases {
            assert_eq!(secret_summary(&items, duration, &|_| None), sentence);
        }
        let cut = secret_summary(&[item(&long, &one), item("b", &[])], "once", &|_| None);
        assert!(cut.chars().count() <= 200, "{cut}");
        assert!(
            cut.starts_with(
                "Approve 2 requests from x to use 2 secrets and sign in with the logins among \
                 them once: login-nnn"
            ),
            "{cut}"
        );
    }

    #[test]
    fn a_fonsos_name_stands_with_the_end_of_its_id_that_is_never_cut() {
        const BALCONY: &str = "agent_000000000000d01e";
        const CEDAR: &str = "agent_4444444444444444";
        let uses = |name: &str, id: &str, workers| DesktopSecretItem::Use {
            name: name.into(),
            who: Asker::Fonso(id.into()),
            workers,
            sign_in_sites: Vec::new(),
        };
        let longest = "n".repeat(crate::display_name::MAX_DISPLAY_NAME_CHARS);
        let long_secret = "s".repeat(300);
        let ask = |items: &[DesktopSecretItem], duration: &str, called: &str| {
            let sentence = secret_summary(items, duration, &|id| {
                (id == BALCONY).then(|| called.to_owned())
            });
            assert!(sentence.chars().count() <= 200, "{sentence}");
            sentence
        };
        assert_eq!(
            ask(&[uses("practice-page", BALCONY, false)], "once", "Balcony"),
            "Allow Balcony (agent …d01e) to use the secret practice-page once."
        );
        assert_eq!(
            ask(
                &[uses("practice-page", BALCONY, true)],
                "permanent",
                "Balcony"
            ),
            "Allow Balcony (agent …d01e) and its workers to use the secret practice-page until \
             you revoke it."
        );
        // Nobody knows a name for this one.
        assert_eq!(
            ask(&[uses("practice-page", CEDAR, false)], "once", "Balcony"),
            "Allow agent_4444444444444444 to use the secret practice-page once."
        );
        for (called, workers, words) in [
            ("Balcony", false, ""),
            ("Balcony", true, " and its workers"),
            (longest.as_str(), false, ""),
            (longest.as_str(), true, " and its workers"),
        ] {
            let one = ask(&[uses(&long_secret, BALCONY, workers)], "permanent", called);
            assert_eq!(one.chars().count(), 200);
            assert!(one.starts_with(&format!(
                "Allow {called} (agent …d01e){words} to use the secret sss"
            )));
            assert!(one.ends_with("s… until you revoke it."));
            let many: Vec<_> = (0..32)
                .map(|n| uses(&format!("{long_secret}{n}"), BALCONY, workers))
                .collect();
            let many = ask(&many, "permanent", called);
            assert_eq!(many.chars().count(), 200);
            assert!(many.starts_with(&format!(
                "Approve 32 requests from {called} (agent …d01e){words} to use 32 secrets until \
                 you revoke them: sss"
            )));
        }
        // An owner that isn't a Fonso gets no name, even if its text looks like an id.
        let owner = DesktopSecretItem::Use {
            name: "a".into(),
            who: Asker::Owner(BALCONY.into()),
            workers: false,
            sign_in_sites: Vec::new(),
        };
        assert_eq!(
            ask(&[owner], "once", "Balcony"),
            format!("Allow {BALCONY} to use the secret a once.")
        );
    }

    /// The library's cases for the reader of a document that a card approves together with
    /// grants, through the check that `secret.approve` makes for its envelope.
    #[test]
    fn published_list_vectors_replay_through_the_envelope_signature_check() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/fleet-records-v1/list-vectors.json"
        ))
        .unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let documents: Vec<String> = vectors["lists"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|list| list["documents"].as_array().unwrap())
            .map(|document| text(&document["canonical_document"]))
            .collect();
        let mut seen = (0, 0);
        for case in vectors["verify_list"].as_array().unwrap() {
            let name = text(&case["name"]);
            // An envelope always names a device, never a computer.
            let Some(fingerprint) = case["signer"]["fingerprint"].as_str() else {
                assert_eq!(name, "list_beside_computer_signer");
                continue;
            };
            let digest = text(&case["digest"]);
            let document = documents
                .iter()
                .find(|document| format!("{:x}", Sha256::digest(document)) == digest)
                .unwrap();
            let digests: Vec<String> = serde_json::from_value(case["digests"].clone()).unwrap();
            let decoded =
                |member: &str| BASE64_URL_SAFE_NO_PAD.decode(text(&case[member])).unwrap();
            let (signature, public_key) = (decoded("signature"), decoded("public_key"));
            let verifies = |digests| {
                FleetSignature {
                    signature: &signature,
                    digests,
                    this_computer: false,
                }
                .verifies(document.as_bytes(), fingerprint, &public_key)
            };
            assert_eq!(
                verifies(Some(&digests)),
                case["expected"] == "verified",
                "{name}"
            );
            assert!(!verifies(None), "{name} without its list");
            seen.0 += 1;
            seen.1 += usize::from(case["expected"] == "verified");
        }
        assert_eq!(seen, (28, 2));
    }

    /// The Alfonso app tests against these two published sets, which show desktop approvals
    /// sent without a device key. The vault no longer serves that route, so nothing can
    /// replay the approvals and nothing may regenerate the files: this test only keeps
    /// every byte as published.
    #[test]
    fn published_unsigned_desktop_samples_keep_their_bytes() {
        let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
        for (version, sums_digest) in [
            (
                "v1",
                "7300ba195f672692d018d7f3c4e5a3bb3fd3e97cb11d800698fda0f4264f9e0b",
            ),
            (
                "v2",
                "8a9d6b37fd3a62aa592bb50aec55190f9d620db25e20e2742cdbfe09694f393d",
            ),
        ] {
            let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "tests/vectors/desktop-dev-approval-vectors-{version}"
            ));
            let sums = std::fs::read(folder.join("SHA256SUMS")).unwrap();
            assert_eq!(digest(&sums), sums_digest, "{version}");
            let mut listed = vec!["SHA256SUMS".to_owned()];
            for line in std::str::from_utf8(&sums).unwrap().lines() {
                let (expected, name) = line.split_once("  ").unwrap();
                let bytes = std::fs::read(folder.join(name)).unwrap();
                assert_eq!(digest(&bytes), expected, "{version}/{name}");
                listed.push(name.to_owned());
            }
            let mut present: Vec<String> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            present.sort();
            listed.sort();
            assert_eq!(present, listed, "{version}");
        }
    }

    const LABEL_T_HEX: &str = "11111111111111111111111111111111";
    const LABEL_T_ID: &str = "fed-computer:11111111111111111111111111111111";
    const LABEL_M_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const LABEL_M_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const LABEL_F_SELF: &str = "33333333333333333333333333333333";
    const LABEL_F_OTHER: &str = "22222222222222222222222222222222";

    fn allow_all_chars(_: char) -> bool {
        true
    }

    fn refuse_fff9(c: char) -> bool {
        c != '\u{fff9}'
    }

    #[test]
    fn delete_elsewhere_confirmation_binds_more_than_the_displayed_name() {
        use super::{same_elsewhere_target, ElsewhereDeleteTarget};
        use crate::store::{
            store_agent_secrets::delete_elsewhere::ElsewhereDeleteBinding, SyncResolveCandidate,
        };

        let target = |machine, computer, item: &str, version| {
            let binding = ElsewhereDeleteBinding::new("sudo", machine).unwrap();
            let items = [SyncResolveCandidate {
                item_id: item.into(),
                version,
            }];
            ElsewhereDeleteTarget::from_binding(binding, computer, &items).unwrap()
        };
        let first = target(LABEL_M_A, LABEL_T_ID, LABEL_F_SELF, 1);
        assert!(same_elsewhere_target(Some(&first), Some(&first)));
        assert!(!same_elsewhere_target(Some(&first), None));
        assert!(!same_elsewhere_target(None, Some(&first)));
        for changed in [
            target(LABEL_M_B, LABEL_T_ID, LABEL_F_SELF, 1),
            target(
                LABEL_M_A,
                &format!("fed-computer:{LABEL_F_OTHER}"),
                LABEL_F_SELF,
                1,
            ),
            target(LABEL_M_A, LABEL_T_ID, LABEL_F_OTHER, 1),
            target(LABEL_M_A, LABEL_T_ID, LABEL_F_SELF, 2),
        ] {
            assert!(!same_elsewhere_target(Some(&first), Some(&changed)));
        }
    }

    fn target_row(name: Option<Value>, machine: &str) -> Value {
        let mut row = json!({"fingerprint": LABEL_T_HEX, "machine_id": machine});
        if let Some(name) = name {
            row["name"] = name;
        }
        row
    }

    fn self_row(name: Option<Value>) -> Value {
        let mut row = json!({"fingerprint": LABEL_F_SELF, "machine_id": LABEL_M_B});
        if let Some(name) = name {
            row["name"] = name;
        }
        row
    }

    fn roster(rows: Value, self_value: Option<Value>) -> Value {
        let mut value = json!({"computers": rows});
        if let Some(self_value) = self_value {
            value["self"] = self_value;
        }
        value
    }

    fn assert_question_ok(question: &str) {
        assert!(question.chars().count() <= 200, "{question}");
        assert_eq!(clean_label(question), question, "{question}");
    }

    fn label_sentence(roster: &Value, pinned: Option<&str>, predicate: fn(char) -> bool) -> String {
        let label = select_elsewhere_label(LABEL_T_ID, pinned, roster, predicate);
        let sentence = elsewhere_delete_question("sudo", LABEL_T_ID, label.as_ref());
        assert_question_ok(&sentence);
        sentence
    }

    #[test]
    fn delete_elsewhere_label_selector_name_modes_and_uniqueness_inputs() {
        let birch = target_row(Some(json!("Birch")), LABEL_M_A);
        // No label gives the full secret.computer id alone.
        let id_only =
            format!("Delete all synced copies of the saved password sudo for {LABEL_T_ID}?");
        assert_eq!(elsewhere_delete_question("sudo", LABEL_T_ID, None), id_only);

        // Safe, unique label stands alone; unnamed neighbours do not count against it.
        for self_value in [
            self_row(Some(json!("Oak"))),
            self_row(None),
            self_row(Some(json!(""))),
        ] {
            for neighbour in [
                json!({"fingerprint": LABEL_F_OTHER}),
                json!({"fingerprint": LABEL_F_OTHER, "name": ""}),
                json!({"fingerprint": LABEL_F_OTHER, "name": "Willow"}),
            ] {
                let r = roster(json!([birch.clone(), neighbour]), Some(self_value.clone()));
                assert_eq!(
                    label_sentence(&r, Some(LABEL_M_A), allow_all_chars),
                    "Delete all synced copies of the saved password sudo for Birch?"
                );
            }
        }

        // Shared labels (with self, another computer, a fingerprint-less entry, or case /
        // invisible-character variants) and unconfirmed uniqueness add the full id.
        let name_and_id = format!(
            "Delete all synced copies of the saved password sudo for Birch ({LABEL_T_ID})?"
        );
        let other_named = |name: Value| json!({"fingerprint": LABEL_F_OTHER, "machine_id": LABEL_M_B, "name": name});
        let other_no_fp = |fp: Value| json!({"fingerprint": fp, "name": "Birch"});
        let cases = [
            (vec![birch.clone()], Some(self_row(Some(json!("birch"))))),
            (vec![birch.clone()], Some(self_row(Some(json!("Birch"))))),
            (
                vec![birch.clone(), other_named(json!("Birch"))],
                Some(self_row(Some(json!("Oak")))),
            ),
            (
                vec![birch.clone(), other_named(json!("BIRCH"))],
                Some(self_row(Some(json!("Oak")))),
            ),
            (
                vec![birch.clone(), other_named(json!("Bir\u{200b}ch"))],
                Some(self_row(Some(json!("Oak")))),
            ),
            (
                vec![birch.clone(), other_no_fp(json!(null))],
                Some(self_row(Some(json!("Oak")))),
            ),
            (
                vec![birch.clone(), other_no_fp(json!("not-a-fp"))],
                Some(self_row(Some(json!("Oak")))),
            ),
            // self missing or malformed, or list entries malformed for uniqueness.
            (vec![birch.clone()], None),
            (vec![birch.clone()], Some(json!(null))),
            (vec![birch.clone()], Some(json!("self"))),
            (vec![birch.clone()], Some(self_row(Some(json!(null))))),
            (vec![birch.clone()], Some(self_row(Some(json!(7))))),
            (
                vec![birch.clone(), json!(null)],
                Some(self_row(Some(json!("Oak")))),
            ),
            (
                vec![birch.clone(), json!(42)],
                Some(self_row(Some(json!("Oak")))),
            ),
            (
                vec![
                    birch.clone(),
                    json!({"fingerprint": LABEL_F_OTHER, "name": null}),
                ],
                Some(self_row(Some(json!("Oak")))),
            ),
            (
                vec![
                    birch.clone(),
                    json!({"fingerprint": LABEL_F_OTHER, "name": 42}),
                ],
                Some(self_row(Some(json!("Oak")))),
            ),
        ];
        for (rows, self_value) in cases {
            let r = roster(json!(rows), self_value);
            assert_eq!(
                label_sentence(&r, Some(LABEL_M_A), allow_all_chars),
                name_and_id,
                "{r}"
            );
        }

        // Unusable replies or missing/non-string target names give the id alone.
        let id_alone_cases = [
            json!([]),
            json!({}),
            json!({"computers": null}),
            json!({"computers": {}}),
            json!({"computers": "Birch"}),
            json!({"error": {"code": "unavailable"}, "computers": [birch.clone()]}),
        ];
        for r in id_alone_cases {
            assert_eq!(
                label_sentence(&r, Some(LABEL_M_A), allow_all_chars),
                id_only,
                "{r}"
            );
        }
        for rows in [
            json!([]),
            json!([target_row(None, LABEL_M_A)]),
            json!([target_row(Some(json!(null)), LABEL_M_A)]),
            json!([target_row(Some(json!(42)), LABEL_M_A)]),
            json!([target_row(Some(json!("")), LABEL_M_A)]),
        ] {
            let r = roster(rows, Some(self_row(Some(json!("Oak")))));
            assert_eq!(
                label_sentence(&r, Some(LABEL_M_A), allow_all_chars),
                id_only,
                "{r}"
            );
        }
    }

    #[test]
    fn delete_elsewhere_label_selector_unsafe_conflicting_predicate_and_pinned_machine() {
        let id_only =
            format!("Delete all synced copies of the saved password sudo for {LABEL_T_ID}?");
        let self_ok = Some(self_row(Some(json!("Oak"))));
        for raw in [
            "",
            " Birch",
            "Birch ",
            "Bi\tch",
            "Bi\u{200b}rch",
            "Bir\u{00ad}ch",
            "Birch\u{2028}",
            "Bi\nrch",
            "0123456789abcdef0123456789abcdef",
            "0123456789ABCDEF0123456789ABCDEF",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
            "fed-computer:11111111111111111111111111111111",
            "FED-COMPUTER:11111111111111111111111111111111",
            "Fed-Computer:11111111111111111111111111111111",
        ] {
            let r = roster(
                json!([target_row(Some(json!(raw)), LABEL_M_A)]),
                self_ok.clone(),
            );
            assert_eq!(
                label_sentence(&r, Some(LABEL_M_A), allow_all_chars),
                id_only,
                "{raw:?}"
            );
        }
        // A name that cleaning would make look safe is still refused on the raw name.
        let padded = roster(
            json!([target_row(Some(json!(" Birch ")), LABEL_M_A)]),
            self_ok.clone(),
        );
        assert_eq!(label_sentence(&padded, None, allow_all_chars), id_only);

        // Explicit daemon display predicate can refuse a character clean_label keeps.
        let annotated = roster(
            json!([target_row(Some(json!("Bi\u{fff9}rch")), LABEL_M_A)]),
            self_ok.clone(),
        );
        assert_eq!(clean_label("Bi\u{fff9}rch"), "Bi\u{fff9}rch");
        assert_eq!(
            label_sentence(&annotated, Some(LABEL_M_A), allow_all_chars),
            "Delete all synced copies of the saved password sudo for Bi\u{fff9}rch?"
        );
        assert_eq!(
            label_sentence(&annotated, Some(LABEL_M_A), refuse_fff9),
            id_only
        );

        // Length alone does not make a label unsafe.
        let long_name = format!("Birch-{}", "x".repeat(200));
        let long_r = roster(
            json!([target_row(Some(json!(long_name)), LABEL_M_A)]),
            self_ok.clone(),
        );
        assert!(
            select_elsewhere_label(LABEL_T_ID, Some(LABEL_M_A), &long_r, refuse_fff9).is_some()
        );

        // Conflicting entries for the target's id, in either order.
        let first = target_row(Some(json!("Birch")), LABEL_M_A);
        let second_name = target_row(Some(json!("Alder")), LABEL_M_A);
        let second_machine = target_row(Some(json!("Birch")), LABEL_M_B);
        for other in [second_name, second_machine.clone()] {
            for rows in [
                json!([first.clone(), other.clone()]),
                json!([other, first.clone()]),
            ] {
                let r = roster(rows, self_ok.clone());
                assert_eq!(label_sentence(&r, None, allow_all_chars), id_only, "{r}");
                assert_eq!(
                    label_sentence(&r, Some(LABEL_M_A), allow_all_chars),
                    id_only
                );
            }
        }
        // Identical duplicate rows for the target do not make its name shared.
        let dup = roster(json!([first.clone(), first.clone()]), self_ok.clone());
        assert_eq!(
            label_sentence(&dup, Some(LABEL_M_A), allow_all_chars),
            "Delete all synced copies of the saved password sudo for Birch?"
        );

        // Pinned machine is checked only where known (trusted desktop).
        let other_machine_row = roster(json!([second_machine]), self_ok.clone());
        assert_eq!(
            label_sentence(&other_machine_row, Some(LABEL_M_A), allow_all_chars),
            id_only
        );
        assert_eq!(
            label_sentence(&other_machine_row, None, allow_all_chars),
            "Delete all synced copies of the saved password sudo for Birch?"
        );

        // Lookup matches the full fed-computer fingerprint only, never a machine id or
        // another entry's matching name.
        let machine_id_as_id = format!("fed-computer:{LABEL_M_A}");
        let by_machine_only = roster(
            json!([{"fingerprint": LABEL_F_OTHER, "machine_id": LABEL_M_A, "name": "Birch"}]),
            self_ok,
        );
        let label =
            select_elsewhere_label(&machine_id_as_id, None, &by_machine_only, allow_all_chars);
        assert!(label.is_none());
        assert_eq!(
            elsewhere_delete_question("sudo", &machine_id_as_id, label.as_ref()),
            format!("Delete all synced copies of the saved password sudo for {machine_id_as_id}?")
        );
    }

    #[test]
    fn delete_elsewhere_question_cuts_only_label_and_stays_distinguishable() {
        let password = "s".repeat(64);
        let long_label = format!("Birch {}", "x".repeat(120));
        let label = select_elsewhere_label(
            LABEL_T_ID,
            Some(LABEL_M_A),
            &roster(
                json!([
                    target_row(Some(json!(long_label)), LABEL_M_A),
                    json!({"fingerprint": LABEL_F_OTHER, "name": "Birch"}),
                ]),
                Some(self_row(Some(json!("Oak")))),
            ),
            allow_all_chars,
        )
        .unwrap();
        // Force shared with self so the id suffix is present with the 64-char name.
        let shared_label = select_elsewhere_label(
            LABEL_T_ID,
            Some(LABEL_M_A),
            &roster(
                json!([target_row(Some(json!(long_label)), LABEL_M_A)]),
                Some(self_row(Some(json!(long_label)))),
            ),
            allow_all_chars,
        )
        .unwrap();
        assert_eq!(label.name, long_label);
        let cut_with_id = elsewhere_delete_question(&password, LABEL_T_ID, Some(&shared_label));
        assert_eq!(cut_with_id.chars().count(), 200, "{cut_with_id}");
        assert!(cut_with_id.starts_with(&format!(
            "Delete all synced copies of the saved password {password} for "
        )));
        assert!(
            cut_with_id.ends_with(&format!(" ({LABEL_T_ID})?")),
            "{cut_with_id}"
        );
        assert_question_ok(&cut_with_id);

        let name_alone = elsewhere_delete_question(&password, LABEL_T_ID, Some(&label));
        assert_eq!(name_alone.chars().count(), 200, "{name_alone}");
        assert!(!name_alone.contains(LABEL_T_ID));
        assert!(name_alone.contains(&password));
        assert_question_ok(&name_alone);

        // Two long labels sharing head and tail get different visible cuts (code).
        let make_label = |middle: &str| {
            let raw = format!("{}{}{}", "B".repeat(80), middle, "e".repeat(80));
            select_elsewhere_label(
                LABEL_T_ID,
                None,
                &roster(
                    json!([target_row(Some(json!(raw)), LABEL_M_A)]),
                    Some(self_row(Some(json!("Oak")))),
                ),
                allow_all_chars,
            )
            .unwrap()
        };
        let one = elsewhere_delete_question(&password, LABEL_T_ID, Some(&make_label("1111")));
        let two = elsewhere_delete_question(&password, LABEL_T_ID, Some(&make_label("2222")));
        assert_ne!(one, two);
        assert_eq!(one.chars().count(), 200);
        assert_eq!(two.chars().count(), 200);

        // Two computers with the same short display name stay distinguishable by full id.
        let second_id = "fed-computer:99999999999999999999999999999999";
        let shared_roster = |self_name: &str| {
            roster(
                json!([target_row(Some(json!("Birch")), LABEL_M_A)]),
                Some(self_row(Some(json!(self_name)))),
            )
        };
        let l1 = select_elsewhere_label(LABEL_T_ID, None, &shared_roster("Birch"), allow_all_chars)
            .unwrap();
        let l2 = select_elsewhere_label(second_id, None, &json!({"computers":[{"fingerprint":"99999999999999999999999999999999","name":"Birch"}],"self":{"name":"Birch"}}), allow_all_chars).unwrap();
        let q1 = elsewhere_delete_question(&password, LABEL_T_ID, Some(&l1));
        let q2 = elsewhere_delete_question(&password, second_id, Some(&l2));
        assert_eq!(q1, format!("Delete all synced copies of the saved password {password} for Birch ({LABEL_T_ID})?"));
        assert_eq!(q2, format!("Delete all synced copies of the saved password {password} for Birch ({second_id})?"));
        assert_ne!(q1, q2);
        assert_question_ok(&q1);
        assert_question_ok(&q2);
    }

    #[test]
    fn delete_elsewhere_label_selector_self_participates_as_target_without_double_counting() {
        let id_only =
            format!("Delete all synced copies of the saved password sudo for {LABEL_T_ID}?");
        let name_alone =
            "Delete all synced copies of the saved password sudo for Birch?".to_owned();
        let name_and_id = format!(
            "Delete all synced copies of the saved password sudo for Birch ({LABEL_T_ID})?"
        );
        let self_target = |name: Value, machine: &str| json!({"fingerprint": LABEL_T_HEX, "machine_id": machine, "name": name});

        // Self-only match: target is found in `self` when `computers` is an empty array.
        let self_only = roster(json!([]), Some(self_target(json!("Birch"), LABEL_M_A)));
        assert_eq!(
            label_sentence(&self_only, Some(LABEL_M_A), allow_all_chars),
            name_alone
        );
        assert_eq!(
            label_sentence(&self_only, None, allow_all_chars),
            name_alone
        );
        // Another computer sharing the name still adds the id, while self is not a second computer.
        let self_only_shared = roster(
            json!([{"fingerprint": LABEL_F_OTHER, "machine_id": LABEL_M_B, "name": "Birch"}]),
            Some(self_target(json!("Birch"), LABEL_M_A)),
        );
        assert_eq!(
            label_sentence(&self_only_shared, Some(LABEL_M_A), allow_all_chars),
            name_and_id
        );

        // Self matching the target plus an identical entry in `computers`: self is not counted twice.
        let self_and_list = roster(
            json!([target_row(Some(json!("Birch")), LABEL_M_A)]),
            Some(self_target(json!("Birch"), LABEL_M_A)),
        );
        assert_eq!(
            label_sentence(&self_and_list, Some(LABEL_M_A), allow_all_chars),
            name_alone
        );
        assert_eq!(
            label_sentence(&self_and_list, None, allow_all_chars),
            name_alone
        );

        // Conflicting self vs computers entry for the target id, in either name order.
        for (self_name, list_name) in [("Birch", "Alder"), ("Alder", "Birch")] {
            let conflict = roster(
                json!([target_row(Some(json!(list_name)), LABEL_M_A)]),
                Some(self_target(json!(self_name), LABEL_M_A)),
            );
            assert_eq!(
                label_sentence(&conflict, Some(LABEL_M_A), allow_all_chars),
                id_only
            );
            assert_eq!(label_sentence(&conflict, None, allow_all_chars), id_only);
        }
        let machine_conflict = roster(
            json!([target_row(Some(json!("Birch")), LABEL_M_B)]),
            Some(self_target(json!("Birch"), LABEL_M_A)),
        );
        assert_eq!(
            label_sentence(&machine_conflict, None, allow_all_chars),
            id_only
        );

        // Self-only target row still undergoes name safety and pinned machine checks.
        for bad_name in [json!(" Birch"), json!(null), json!("")] {
            let bad_self = roster(json!([]), Some(self_target(bad_name, LABEL_M_A)));
            assert_eq!(
                label_sentence(&bad_self, Some(LABEL_M_A), allow_all_chars),
                id_only
            );
        }
        let no_name_self = roster(
            json!([]),
            Some(json!({"fingerprint": LABEL_T_HEX, "machine_id": LABEL_M_A})),
        );
        assert_eq!(
            label_sentence(&no_name_self, Some(LABEL_M_A), allow_all_chars),
            id_only
        );
        assert_eq!(
            label_sentence(&self_only, Some(LABEL_M_B), allow_all_chars),
            id_only
        );

        // When self has a different fingerprint it is another computer, not a target row.
        let other_self = roster(
            json!([target_row(Some(json!("Birch")), LABEL_M_A)]),
            Some(self_row(Some(json!("Birch")))),
        );
        assert_eq!(
            label_sentence(&other_self, Some(LABEL_M_A), allow_all_chars),
            name_and_id
        );
    }
}
