//! Desktop admission and the unsigned forms of the shared approval envelopes.
use super::*;
use crate::agent_secret::{verify_approval_signature, ApprovalEnvelope, SecretError};
use crate::broker_action::{valid_ulid, BrokerActionEnvelope, BROKER_ACTION_ENVELOPE_VERSION};
use crate::gh_manifest::ManifestBindingEnvelope;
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

    /// The caller checks the issue time, after looking for the reply to an identical resend.
    pub(in crate::store) fn manifest(
        &self,
        bytes: &[u8],
        fingerprint: &str,
    ) -> Result<ManifestBindingEnvelope, SecretError> {
        match self {
            Self::Paired {
                public_key,
                signature,
                ..
            } => ManifestBindingEnvelope::verify(bytes, signature, public_key, fingerprint),
            Self::DesktopConfirmed { .. } => {
                ManifestBindingEnvelope::parse_canonical(bytes, fingerprint)
            }
            // Only secret-use envelopes are answered with the fleet consent key.
            Self::FleetDevice { .. } | Self::ThisComputer { .. } => {
                Err(SecretError::ApprovalInvalid)
            }
        }
    }

    /// The caller checks the issue time, after looking for the reply to an identical resend.
    pub(in crate::store) fn broker_action(
        &self,
        bytes: &[u8],
        fingerprint: &str,
    ) -> Result<BrokerActionEnvelope, SecretError> {
        match self {
            Self::Paired {
                public_key,
                signature,
                ..
            } => BrokerActionEnvelope::verify(
                bytes,
                signature,
                public_key,
                fingerprint,
                BROKER_ACTION_ENVELOPE_VERSION,
                valid_ulid,
            ),
            Self::DesktopConfirmed { .. }
            | Self::FleetDevice { .. }
            | Self::ThisComputer { .. } => Err(SecretError::ApprovalInvalid),
        }
    }

    pub(in crate::store) fn actor(&self, fingerprint: &str, manifest: bool) -> String {
        match self {
            Self::Paired { class, .. } | Self::FleetDevice { class, .. } => {
                let route = class.route_id(fingerprint);
                if manifest {
                    format!("{route}/approver:{route}")
                } else {
                    route
                }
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
    Manifest,
    Access,
    Delete,
}

impl DesktopApprovalOp {
    fn applied(self, reply: &Value) -> bool {
        match self {
            Self::Secret | Self::Delete => reply["results"].as_array().is_some_and(|items| {
                !items.is_empty() && items.iter().all(|item| item["outcome"] == "granted")
            }),
            Self::Manifest => reply["status"] == "approved",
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
}

impl DesktopApproval {
    pub fn summary(&self) -> &str {
        &self.summary
    }
}

pub(in crate::store) enum DesktopPreview {
    Reply(Value),
    Replay(Value),
    Summary(String),
    AccessSummary { text: String, name: String },
}

impl DesktopPreview {
    pub(in crate::store) fn into_reply(self) -> Result<Value, SecretError> {
        match self {
            Self::Reply(reply) | Self::Replay(reply) => Ok(reply),
            Self::Summary(_) | Self::AccessSummary { .. } => Err(SecretError::StoreError),
        }
    }
}

fn desktop_fingerprint(computer: &str) -> Result<&str, SecretError> {
    computer
        .strip_prefix(crate::federation::MEMBER_ID_PREFIX)
        .filter(|fp| *fp != RESERVED_FINGERPRINT)
        .ok_or(SecretError::SecretSetupIncomplete)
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
    // Once this vault uses fleet permissions there is no secrets home: a secret delete runs
    // on every vault and the secret sync carries it to the others, and every vault files and
    // answers its own plugin access requests, so the role no longer refuses either.
    if matches!(op, DesktopApprovalOp::Delete | DesktopApprovalOp::Access)
        && crate::store::fleet_records::secrets::permission_mode_is_fleet(conn)
            .map_err(|_| Err(SecretError::StoreError))?
    {
        return phone::self_member(conn).map_err(Err);
    }
    // Entry grants reside on this computer, even when its agent secrets live elsewhere.
    // Other envelopes are refused locally before validation; the reply names the secrets home.
    let role = operator::secret_home_role_conn(conn);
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

pub(super) enum DesktopSecretItem {
    Use {
        name: String,
        who: String,
        /// Whether the permission also covers the workers of `who`.
        workers: bool,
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

pub(super) fn secret_summary(items: &[DesktopSecretItem], duration: &str) -> String {
    use DesktopSecretItem::{Delete, Flow, Use};
    match items {
        [Use { name, who, workers }] => {
            let duration = match duration {
                "once" => " once.",
                "hour" => " for an hour.",
                "session" => " for a day.",
                "permanent" => " until you revoke it.",
                _ => unreachable!("checked secret approval duration"),
            };
            let use_it = if *workers {
                " and its workers to use the secret "
            } else {
                " to use the secret "
            };
            summary(&["Allow ", use_it, duration], &[who, name])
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
            uses_summary(items, duration)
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
fn uses_summary(items: &[DesktopSecretItem], duration: &str) -> String {
    use DesktopSecretItem::{Delete, Flow, Use};
    let mut askers = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    for item in items {
        let (asker, name) = match item {
            Use { name, who, workers } => (("", who.as_str(), *workers), name),
            Flow { name, flow } => (("the automation ", flow.as_str(), false), name),
            // Refused before a summary is made.
            Delete { name, .. } => (("", "", false), name),
        };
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
    let to_use = format!(" to use {secrets}{duration}: ");
    let names = names.join(", ");
    match askers.as_slice() {
        [(kind, who, workers)] => summary(
            &[
                &format!("Approve {} requests from {kind}", items.len()),
                &format!("{}{to_use}", if *workers { " and its workers" } else { "" }),
                "",
            ],
            &[who, &names],
        ),
        askers => {
            let workers = match askers.iter().filter(|asker| asker.2).count() {
                0 => "",
                all if all == askers.len() => " and their workers",
                _ => ", some with their workers,",
            };
            let prefix = format!(
                "Approve {} requests from {} different askers{workers}{to_use}",
                items.len(),
                askers.len()
            );
            summary(&[&prefix, ""], &[&names])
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
                Ok(self
                    .desktop_preview(&read, op, &computer, &bytes, now)?
                    .map(|preview| match preview {
                        DesktopPreview::Reply(reply) | DesktopPreview::Replay(reply) => {
                            DesktopApprovalCheck::Reply(reply)
                        }
                        DesktopPreview::Summary(summary)
                        | DesktopPreview::AccessSummary { text: summary, .. } => {
                            DesktopApprovalCheck::Confirm(DesktopApproval {
                                op,
                                bytes,
                                card_ref,
                                computer,
                                summary,
                            })
                        }
                    }))
            })
            .map_err(|_| SecretError::StoreError)?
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
                    Ok(
                        DesktopPreview::Summary(summary)
                        | DesktopPreview::AccessSummary { text: summary, .. },
                    ) if summary == plan.summary => {}
                    Ok(DesktopPreview::Reply(reply) | DesktopPreview::Replay(reply)) => {
                        return Ok(Err(Ok(reply)))
                    }
                    Ok(DesktopPreview::Summary(_) | DesktopPreview::AccessSummary { .. }) => {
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
            DesktopApprovalOp::Manifest => {
                self.gh_manifest_approval_tx(tx, fingerprint, authority, &plan.bytes, now)
            }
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
            DesktopApprovalOp::Manifest => {
                self.gh_manifest_desktop_preview(tx, fingerprint, authority, bytes, now)
            }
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
    use super::{secret_summary, DesktopSecretItem, FleetSignature};
    use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    #[test]
    fn requests_that_differ_in_who_how_many_or_how_long_have_different_sentences() {
        let uses = |name: &str, who: &str, workers| DesktopSecretItem::Use {
            name: name.into(),
            who: who.into(),
            workers,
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
            assert_eq!(secret_summary(&items, duration), sentence);
            assert!(seen.insert(sentence));
        }
        // Long names are cut, never what the person decides about.
        let cut = secret_summary(
            &[uses(&long, &long, true), uses("b", &long, true)],
            "permanent",
        );
        assert!(cut.chars().count() <= 200, "{cut}");
        assert!(cut.starts_with("Approve 2 requests from nnn"));
        assert!(cut.contains("… and its workers to use 2 secrets until you revoke them: nnn"));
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
}
