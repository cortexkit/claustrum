//! One desktop confirmation for an atomic set of pending flow and access approvals.
use super::*;
use rusqlite::{Connection, OptionalExtension};
use std::collections::HashSet;

pub enum DesktopBatchItem {
    Flow {
        bytes: Vec<u8>,
        card_ref: Option<String>,
    },
    Access {
        bytes: Vec<u8>,
    },
}

pub enum DesktopBatchCheck {
    Reply(Value),
    Confirm(DesktopApprovalBatch),
}

pub struct DesktopApprovalBatch {
    plans: Vec<DesktopApproval>,
    summary: String,
}

impl DesktopApprovalBatch {
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// The first millisecond at which one of the answers is late, and with it all of them.
    pub fn late_from_ms(&self) -> i64 {
        self.plans
            .iter()
            .map(DesktopApproval::late_from_ms)
            .min()
            .unwrap_or_default()
    }

    /// The reply when an answer no longer counts by the time of the commit.
    pub fn stale_reply() -> Value {
        json!({"error":{"code":"approval_stale","class":"permanent"}})
    }
}

#[derive(Eq, Hash, PartialEq)]
struct FlowGrantKey {
    entry: bool,
    flow_id: String,
    version: i64,
    code_hash: String,
    install_id: String,
    subject: String,
}

struct FlowRequest {
    key: Option<FlowGrantKey>,
    consumed: bool,
    expires_at_ms: i64,
}

impl FlowRequest {
    fn read(conn: &Connection, request_id: &str) -> rusqlite::Result<Option<Self>> {
        conn.query_row(
            "SELECT 1,flow_id,flow_version,flow_code_hash,flow_install_id,provider,consumed,request_expires_at_ms \
             FROM flow_entry_requests WHERE request_id=?1 UNION ALL \
             SELECT 0,flow_id,flow_version,flow_code_hash,flow_install_id,secret_name,consumed,request_expires_at_ms \
             FROM secret_pending_requests WHERE request_id=?1 LIMIT 1",
            [request_id],
            |r| {
                let key = if let Some(flow_id) = r.get(1)? {
                    Some(FlowGrantKey {
                        entry: r.get(0)?,
                        flow_id,
                        version: r.get(2)?,
                        code_hash: r.get(3)?,
                        install_id: r.get(4)?,
                        subject: r.get(5)?,
                    })
                } else {
                    None
                };
                Ok(Self { key, consumed: r.get(6)?, expires_at_ms: r.get(7)? })
            },
        ).optional()
    }
}

struct Item<'a> {
    op: DesktopApprovalOp,
    bytes: &'a [u8],
    card_ref: Option<&'a str>,
    fingerprint: String,
    request_id: String,
    flow: Option<FlowRequest>,
}

impl<'a> Item<'a> {
    fn parse(item: &'a DesktopBatchItem) -> Result<Self, SecretError> {
        let invalid = SecretError::InvalidParams;
        let (op, bytes, card_ref) = match item {
            DesktopBatchItem::Flow { bytes, card_ref } => {
                (DesktopApprovalOp::Secret, bytes, card_ref.as_deref())
            }
            DesktopBatchItem::Access { bytes } => (DesktopApprovalOp::Access, bytes, None),
        };
        // Check the canonical envelope here; match its fingerprint to the admitted
        // computer later, in the same order as the other single-approval checks.
        let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid)?;
        let fingerprint = value["device_fingerprint"].as_str().ok_or(invalid)?;
        let request_id = if matches!(op, DesktopApprovalOp::Secret) {
            let envelope =
                ApprovalEnvelope::parse_canonical(bytes, fingerprint).map_err(|_| invalid)?;
            let [item] = envelope.items.as_slice() else {
                return Err(invalid);
            };
            if envelope.decision != "allow"
                || envelope.duration != "version"
                || envelope.grant_expires_at_ms != 0
            {
                return Err(invalid);
            }
            item.request_id.clone()
        } else {
            crate::store::access_approval::parse_desktop_access_envelope(bytes, fingerprint)
                .map_err(|_| invalid)?
                .request_id
        };
        Ok(Self {
            op,
            bytes,
            card_ref,
            fingerprint: fingerprint.to_owned(),
            request_id,
            flow: None,
        })
    }
}

impl EncryptedStore {
    /// Validate every item without writing, before the daemon shows a confirmation.
    pub fn check_desktop_approval_batch(
        &self,
        items: Vec<DesktopBatchItem>,
        now: i64,
    ) -> Result<DesktopBatchCheck, SecretError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                if !secret_desktop_confirm_enabled(&read) {
                    return Ok(Err(SecretError::NotFound));
                }
                let mut items = match items.iter().map(Item::parse).collect::<Result<Vec<_>, _>>() {
                    Ok(items) if !items.is_empty() => items,
                    _ => return Ok(Err(SecretError::InvalidParams)),
                };
                let mut requests = HashSet::new();
                let mut flow_targets = HashSet::new();
                for item in &mut items {
                    if !requests.insert(item.request_id.as_str()) {
                        return Ok(Err(SecretError::InvalidParams));
                    }
                    if matches!(item.op, DesktopApprovalOp::Secret) {
                        item.flow = FlowRequest::read(&read, &item.request_id)?;
                        if let Some(flow) = &item.flow {
                            let Some(key) = &flow.key else {
                                return Ok(Err(SecretError::InvalidParams));
                            };
                            if !flow_targets.insert(key) {
                                return Ok(Err(SecretError::InvalidParams));
                            }
                        }
                    }
                }
                let mut names = Vec::with_capacity(items.len());
                let mut plans = Vec::with_capacity(items.len());
                for item in &items {
                    let computer = match desktop_computer(&read, item.op, item.bytes, false, now) {
                        Ok(computer) => computer,
                        Err(refusal) => return Ok(refusal.map(DesktopBatchCheck::Reply)),
                    };
                    let (text, name) = match self
                        .desktop_preview(&read, item.op, &computer, item.bytes, now)?
                    {
                        Ok(DesktopPreview::Summary { text, .. }) => {
                            let Some(key) = item.flow.as_ref().and_then(|flow| flow.key.as_ref())
                            else {
                                return Ok(Err(SecretError::ApprovalInvalid));
                            };
                            (text, key.flow_id.clone())
                        }
                        Ok(DesktopPreview::AccessSummary { text, name }) => (text, name),
                        Ok(DesktopPreview::Replay(_)) => {
                            return Ok(Err(SecretError::AlreadyDecided))
                        }
                        Ok(DesktopPreview::Reply(reply)) => {
                            if reply["results"][0]["code"] == "approval_invalid"
                                && desktop_fingerprint(&computer) == Ok(item.fingerprint.as_str())
                            {
                                if let Some(flow) = &item.flow {
                                    if flow.consumed {
                                        return Ok(Err(SecretError::AlreadyDecided));
                                    }
                                    if now >= flow.expires_at_ms {
                                        return Ok(Err(SecretError::Expired));
                                    }
                                }
                                return Ok(Err(SecretError::ApprovalInvalid));
                            }
                            if let Some(code) = reply["results"][0]["code"].as_str() {
                                return Ok(Ok(DesktopBatchCheck::Reply(
                                    json!({"error":{"code":code,"class":"permanent"}}),
                                )));
                            }
                            return Ok(Ok(DesktopBatchCheck::Reply(reply)));
                        }
                        Err(error) => return Ok(Err(error)),
                    };
                    let late_from_ms = match late_from_ms(&read, item.op, &computer, item.bytes)? {
                        Ok(late_from_ms) => late_from_ms,
                        Err(error) => return Ok(Err(error)),
                    };
                    names.push(name);
                    plans.push(DesktopApproval {
                        op: item.op,
                        bytes: item.bytes.to_vec(),
                        card_ref: item.card_ref.map(str::to_owned),
                        computer,
                        summary: text,
                        // Only automations and plugins ask in a batch, never a Fonso.
                        card: None,
                        late_from_ms,
                    });
                }
                Ok(Ok(DesktopBatchCheck::Confirm(DesktopApprovalBatch {
                    plans,
                    summary: batch_summary(&names),
                })))
            })
            .map_err(|_| SecretError::StoreError)?
    }

    /// Recheck the approved work under the writer and roll it all back on any refusal.
    pub fn commit_desktop_approval_batch(
        &self,
        batch: DesktopApprovalBatch,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        let applied = self
            .fenced_write_or_rollback(|tx| {
                let now = clock();
                for plan in &batch.plans {
                    if !desktop_computer(tx, plan.op, &plan.bytes, false, now)
                        .is_ok_and(|computer| computer == plan.computer)
                    {
                        return Ok(Err(()));
                    }
                    let text = match self.desktop_preview(
                        tx,
                        plan.op,
                        &plan.computer,
                        &plan.bytes,
                        now,
                    )? {
                        Ok(
                            DesktopPreview::Summary { text, .. }
                            | DesktopPreview::AccessSummary { text, .. },
                        ) => text,
                        _ => return Ok(Err(())),
                    };
                    if text != plan.summary {
                        return Ok(Err(()));
                    }
                }
                for plan in &batch.plans {
                    if !self
                        .desktop_apply(tx, plan, now)?
                        .is_ok_and(|reply| plan.op.applied(&reply))
                    {
                        return Ok(Err(()));
                    }
                }
                Ok(Ok(json!({"status":"approved","applied":batch.plans.len()})))
            })
            .map_err(|_| SecretError::StoreError)?;
        Ok(applied.unwrap_or_else(|()| DesktopApprovalBatch::stale_reply()))
    }
}

fn batch_summary(names: &[String]) -> String {
    if names.len() == 1 {
        return summary(&["Approve 1 vault permission for ", ""], &[&names[0]]);
    }
    let prefix = format!("Approve {} vault permissions", names.len());
    if names.iter().all(|name| name == &names[0]) {
        summary(&[&format!("{prefix} for "), ""], &[&names[0]])
    } else {
        prefix
    }
}
