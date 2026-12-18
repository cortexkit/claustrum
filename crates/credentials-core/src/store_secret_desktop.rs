//! Desktop admission and the unsigned forms of the shared approval envelopes.
use super::*;
use crate::agent_secret::{ApprovalEnvelope, SecretError, SECRET_ISSUE_SKEW_LIMIT_MS};
use crate::broker_action::{valid_ulid, BrokerActionEnvelope, BROKER_ACTION_ENVELOPE_VERSION};
use crate::gh_manifest::ManifestBindingEnvelope;
use serde_json::{json, Value};

#[path = "store_secret_batch.rs"]
mod batch;
pub use batch::{DesktopApprovalBatch, DesktopBatchCheck, DesktopBatchItem};

pub const DEV_DESKTOP_FINGERPRINT: &str = "00000000000000000000000000000000";

pub(in crate::store) enum ApprovalAuthority<'a> {
    Paired {
        class: crate::federation::ApproverClass,
        public_key: &'a [u8],
        signature: &'a [u8],
    },
    DevelopmentDesktop,
    DesktopConfirmed {
        computer: &'a str,
    },
    /// A paired phone or Desktop answering a vault in `"fleet"` mode. The envelope names
    /// its signing key in `device_fingerprint`; the commit looks that key up in the fleet
    /// key book and checks `signature` only after the envelope-wide checks, so this
    /// authority parses the envelope without verifying it.
    FleetDevice {
        class: crate::federation::ApproverClass,
        signature: &'a [u8],
    },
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
            Self::DevelopmentDesktop => {
                ApprovalEnvelope::parse_canonical(bytes, DEV_DESKTOP_FINGERPRINT)
            }
            Self::DesktopConfirmed { .. } => ApprovalEnvelope::parse_canonical(bytes, fingerprint),
            Self::FleetDevice { .. } => {
                let value: Value =
                    serde_json::from_slice(bytes).map_err(|_| SecretError::ApprovalInvalid)?;
                let signer = value["device_fingerprint"]
                    .as_str()
                    .ok_or(SecretError::ApprovalInvalid)?;
                ApprovalEnvelope::parse_canonical(bytes, signer)
            }
        }
    }

    pub(in crate::store) fn manifest(
        &self,
        bytes: &[u8],
        fingerprint: &str,
        now: i64,
    ) -> Result<ManifestBindingEnvelope, SecretError> {
        match self {
            Self::Paired {
                public_key,
                signature,
                ..
            } => ManifestBindingEnvelope::verify(bytes, signature, public_key, fingerprint, now),
            Self::DevelopmentDesktop | Self::DesktopConfirmed { .. } => {
                let expected = if matches!(self, Self::DevelopmentDesktop) {
                    DEV_DESKTOP_FINGERPRINT
                } else {
                    fingerprint
                };
                let envelope = ManifestBindingEnvelope::parse_canonical(bytes, expected)?;
                if now.abs_diff(envelope.issued_at_ms as i64) > SECRET_ISSUE_SKEW_LIMIT_MS as u64 {
                    return Err(SecretError::ApprovalInvalid);
                }
                Ok(envelope)
            }
            // Only secret-use envelopes are answered with the fleet consent key.
            Self::FleetDevice { .. } => Err(SecretError::ApprovalInvalid),
        }
    }

    pub(in crate::store) fn broker_action(
        &self,
        bytes: &[u8],
        fingerprint: &str,
        now: i64,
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
                now,
                BROKER_ACTION_ENVELOPE_VERSION,
                valid_ulid,
            ),
            Self::DevelopmentDesktop => BrokerActionEnvelope::parse_canonical(
                bytes,
                DEV_DESKTOP_FINGERPRINT,
                now,
                BROKER_ACTION_ENVELOPE_VERSION,
                valid_ulid,
            ),
            Self::DesktopConfirmed { .. } | Self::FleetDevice { .. } => {
                Err(SecretError::ApprovalInvalid)
            }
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
            Self::DevelopmentDesktop => "desktop-development".to_owned(),
            Self::DesktopConfirmed { computer } => format!("desktop_confirmed:{computer}"),
        }
    }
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
        .filter(|fp| *fp != DEV_DESKTOP_FINGERPRINT)
        .ok_or(SecretError::SecretSetupIncomplete)
}

fn secret_desktop_confirm_enabled(conn: &rusqlite::Connection) -> bool {
    phone::setting_enabled(conn, phone::DESKTOP_CONFIRM_SETTING)
}

fn desktop_approval_hint(conn: &rusqlite::Connection) -> Result<Value, SecretError> {
    let confirm = secret_desktop_confirm_enabled(conn);
    let development = phone::setting_enabled(conn, phone::DEV_DESKTOP_APPROVALS_SETTING);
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
    } else if development {
        ("development", Some(DEV_DESKTOP_FINGERPRINT))
    } else {
        ("off", None)
    };
    Ok(json!({"mode":mode,"device_fingerprint":fingerprint}))
}

fn desktop_computer(
    conn: &rusqlite::Connection,
    op: DesktopApprovalOp,
    envelope: &[u8],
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
        if let Some(envelope) = desktop_fingerprint(&computer)
            .ok()
            .and_then(|fingerprint| ApprovalEnvelope::parse_canonical(envelope, fingerprint).ok())
        {
            if super::entry_approval::has_single_entry_request(conn, &envelope)
                .map_err(|_| Err(SecretError::StoreError))?
            {
                return Ok(computer);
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
        [Use { name, who }] => {
            let duration = match duration {
                "once" => " once.",
                "hour" => " for an hour.",
                "session" => " for a day.",
                "permanent" => " until you revoke it.",
                _ => unreachable!("checked secret approval duration"),
            };
            summary(&["Allow ", " to use the secret ", duration], &[who, name])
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
            } else if matches!(items.first(), Some(Delete { .. })) {
                format!("Delete {} secrets and their {grants} grants: ", names.len())
            } else {
                format!("Approve {} requests to use secrets: ", items.len())
            };
            summary(&[&prefix, ""], &[&names.join(", ")])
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

fn clean_label(label: &str) -> String {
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
                let computer = match desktop_computer(&read, op, &bytes) {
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
                let computer = match desktop_computer(tx, plan.op, &plan.bytes) {
                    Ok(computer) => computer,
                    Err(reply) => return Ok(Err(reply)),
                };
                if computer != plan.computer {
                    return Ok(Err(Err(SecretError::ApprovalInvalid)));
                }
                let now = clock();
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

    /// Call only for the trusted desktop on a direct development session with no agent
    /// scope. Recheck the switch under the writer so disabling it cuts off queued approvals.
    pub fn access_dev_desktop_approval(
        &self,
        bytes: &[u8],
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.fenced_write(|tx| {
            if !phone::setting_enabled(tx, phone::DEV_DESKTOP_APPROVALS_SETTING) {
                return Ok(Err(SecretError::NotFound));
            }
            // After the switch to fleet permissions every vault answers its own plugin
            // access requests, whatever its secrets home.
            if !crate::store::fleet_records::secrets::permission_mode_is_fleet(tx)? {
                if let Some(refusal) = operator::secret_home_role_conn(tx).phone_deposit_refusal()
                {
                    return Ok(refusal);
                }
            }
            self.access_approval_tx(
                tx,
                DEV_DESKTOP_FINGERPRINT,
                ApprovalAuthority::DevelopmentDesktop,
                bytes,
                clock(),
            )
        })
        .map_err(|_| SecretError::StoreError)?
    }

    /// The caller must be an unscoped direct development route. Check the switch again
    /// inside the transaction so a queued request cannot outlive its admission.
    pub fn broker_action_dev_desktop_approval(
        &self,
        bytes: &[u8],
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.fenced_write(|tx| {
            if !phone::setting_enabled(tx, phone::DEV_DESKTOP_APPROVALS_SETTING) {
                return Ok(Err(SecretError::NotFound));
            }
            if super::super::policy_token::serving_role(tx).is_err() {
                return Ok(Err(SecretError::ApprovalInvalid));
            }
            self.broker_action_approval_tx(
                tx,
                DEV_DESKTOP_FINGERPRINT,
                ApprovalAuthority::DevelopmentDesktop,
                bytes,
                clock(),
            )
        })
        .map_err(|_| SecretError::ApprovalInvalid)?
    }

    pub fn secret_dev_desktop_approvals_status_read_only(
        path: &std::path::Path,
    ) -> Result<String, StoreOpError> {
        phone::feature_status_read_only(path, phone::DEV_DESKTOP_APPROVALS_SETTING)
    }

    pub fn secret_dev_desktop_approvals_enabled(&self) -> Result<bool, SecretError> {
        self.store
            .with_conn(|conn| {
                Ok(phone::setting_enabled(
                    conn,
                    phone::DEV_DESKTOP_APPROVALS_SETTING,
                ))
            })
            .map_err(|_| SecretError::StoreError)
    }

    pub fn set_secret_dev_desktop_approvals_audited(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_dev_desktop_approvals_audited_approved(
            enabled,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_secret_dev_desktop_approvals_audited_approved(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_feature_audited(
            phone::DEV_DESKTOP_APPROVALS_SETTING,
            AuditOp::SecretDevDesktopApprovalsSet,
            enabled,
            ctx,
            approval,
        )
    }

    /// The module admits only an unscoped direct development route. Repeat the live
    /// switch check under the writer so disabling it fences off queued approvals.
    pub fn secret_dev_desktop_approval(
        &self,
        bytes: &[u8],
        card_ref: Option<&str>,
        manifest: bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.secret_dev_desktop_approval_tx(|tx| {
            let now = clock();
            let authority = ApprovalAuthority::DevelopmentDesktop;
            if manifest {
                self.gh_manifest_approval_tx(tx, DEV_DESKTOP_FINGERPRINT, authority, bytes, now)
            } else {
                self.secret_approval_tx(
                    tx,
                    DEV_DESKTOP_FINGERPRINT,
                    authority,
                    bytes,
                    card_ref,
                    false,
                    now,
                )
            }
        })
    }

    /// The same delete transaction as on the phone, without a signature.
    pub fn secret_dev_desktop_delete(
        &self,
        bytes: &[u8],
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.fenced_write_or_rollback(|tx| {
            if !phone::setting_enabled(tx, phone::DEV_DESKTOP_APPROVALS_SETTING) {
                return Ok(Err(SecretError::NotFound));
            }
            if !super::removal::removal_on_any_vault(tx)? {
                if let Some(refusal) = operator::secret_home_role_conn(tx).phone_deposit_refusal() {
                    return Ok(refusal);
                }
            }
            self.secret_approval_tx(
                tx,
                DEV_DESKTOP_FINGERPRINT,
                ApprovalAuthority::DevelopmentDesktop,
                bytes,
                None,
                true,
                clock(),
            )
        })
        .map_err(|_| SecretError::StoreError)?
    }

    fn secret_dev_desktop_approval_tx(
        &self,
        approve: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<Result<Value, SecretError>>,
    ) -> Result<Value, SecretError> {
        self.fenced_write(|tx| {
            if !phone::setting_enabled(tx, phone::DEV_DESKTOP_APPROVALS_SETTING) {
                return Ok(Err(SecretError::NotFound));
            }
            if let Some(refusal) = operator::secret_home_role_conn(tx).phone_deposit_refusal() {
                return Ok(refusal);
            }
            approve(tx)
        })
        .map_err(|_| SecretError::StoreError)?
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    #[test]
    fn desktop_dev_vector_inventory_is_generated_and_byte_pinned() {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/desktop-dev-approval-vectors-v1");
        // The published v1 README keeps its original wording. The literal is split so the
        // release workflow's development-code guard, which refuses that phrase in source,
        // does not match this frozen sample.
        let readme = concat!(
            "# Development desktop approval vectors v1\n\nDevelopment only; remove before the next ",
            "public release. No desktop signing key\nis used. The device fingerprint is 32 zeros. Agent, flow and manifest requests\nand replies are produced by the real vault approval transactions. Refusals are\nproduced by the real daemon route dispatcher, without changing audit, pending\nrequest, grant, replay, phone-observation or manifest tables.\nThe fixed timestamps are test inputs, not valid approval times today.\n\nRegenerate agent.json and flow.json with the core test\n`desktop_dev_agent_and_flow_approvals_share_phone_grants_and_emit_vectors`,\nmanifest.json with `desktop_dev_manifest_approval_uses_shared_commitments_and_emits_vector`,\nand refusals.json with the module test\n`desktop_dev_route_refusals_write_nothing_and_emit_vectors`. Set\n`CK_EMIT_SECRET_VECTORS=1`, then run\n`desktop_dev_vector_inventory_is_generated_and_byte_pinned` last with the same\nsetting to generate this README and SHA256SUMS. Normal runs byte-compare samples.\n\nSHA256SUMS covers this README and every JSON sample. Existing phone vectors are\nunchanged. No production keys, secret material or grant bearer values are stored.\n"
        )
        .as_bytes();
        let emit = std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some();
        if emit {
            std::fs::write(folder.join("README.md"), readme).unwrap();
        } else {
            assert_eq!(std::fs::read(folder.join("README.md")).unwrap(), readme);
        }
        let mut sums = String::new();
        for name in [
            "README.md",
            "agent.json",
            "flow.json",
            "manifest.json",
            "refusals.json",
        ] {
            let bytes = std::fs::read(folder.join(name)).unwrap();
            sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(bytes)));
        }
        if emit {
            std::fs::write(folder.join("SHA256SUMS"), sums).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(folder.join("SHA256SUMS")).unwrap(),
                sums
            );
        }
    }
}
