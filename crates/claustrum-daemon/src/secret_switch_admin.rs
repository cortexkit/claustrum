//! The secrets switch's daemon admin ops, `admin.secret_switch_dry_run` and
//! `admin.secret_switch_start`. Both run the readiness checks in
//! `secret_switch_preflight` first and read the live agent heads from Agents and
//! Projects; the dry run then reports what a start would prepare without writing, and
//! the start prepares and commits the switch in one op. `admin.secret_switch_status`
//! reads only the store, so it runs through the shared `apply` path instead.
//!
//! Each of the two asks up to four other modules, one after the other, under one deadline
//! for all of them. The `ck auth` command that sent the op waits a few seconds longer than
//! that for the reply. So it hears the outcome, and no start begins after it has given up.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use credentials_core::{
    fleet_record_guard::{FleetRecordGuard, SwitchCard},
    store::fleet_records::{
        SecretSwitchDataStep, SecretSwitchRefusal, SwitchInventoryEntry, SwitchOutcome, SwitchRole,
        VerifiedHead,
    },
    StoreOpError,
};
use serde_json::{json, Value};
use tokio::time::Instant;

use super::{refused, store_err, AdminOutcome, AdminSurface};
use crate::{
    federation::{management_surface, OutboundClient, RouteCall},
    secret_switch_preflight::{self as preflight, PeerMode, Preflight, Refusal, READERS},
};

/// The binding key for the Agents and Projects call that lists the live agent heads.
const FLEET_IDENTITY_ROUTE: &str = "entorhinal-fleet-identity";

/// The confirmed reader ids, or `invalid_params` when one is not in [`READERS`].
fn confirmed_readers(readers: Vec<String>) -> Result<BTreeSet<String>, AdminOutcome> {
    if readers
        .iter()
        .any(|id| !READERS.iter().any(|(known, _)| known == id))
    {
        return Err(refused("invalid_params", "permanent", None)
            .with_detail("confirmed_readers names an unknown reader"));
    }
    Ok(readers.into_iter().collect())
}

/// The Fonsos Agents and Projects lists as live; `None` when it cannot be read.
pub(crate) async fn live_heads(
    outbound: &OutboundClient,
    budget: Duration,
) -> Option<Vec<VerifiedHead>> {
    let reply = outbound
        .call(
            FLEET_IDENTITY_ROUTE,
            RouteCall {
                target: management_surface("entorhinal"),
                prelude: None,
                request: json!({"method": "agent.fleet_identity", "params": {}}),
            },
            budget,
        )
        .await
        .ok()?;
    decode_heads(&reply)
}

/// The live heads in an `agent.fleet_identity` reply. A reply with a row this build
/// cannot read is treated as no reply, so no permission maps against a partial list.
fn decode_heads(reply: &Value) -> Option<Vec<VerifiedHead>> {
    reply
        .get("agents")?
        .as_array()?
        .iter()
        .map(|row| {
            Some(VerifiedHead {
                agent_id: row.get("agentId")?.as_str()?.to_owned(),
                display_name: row.get("displayName")?.as_str()?.to_owned(),
            })
        })
        .collect()
}

fn peers_json(peers: &[PeerMode]) -> Value {
    peers
        .iter()
        .map(|peer| json!({"member_id": peer.member_id, "mode": peer.mode.as_str()}))
        .collect()
}

/// A readiness refusal as the dry run reports it: the code and what it names.
fn preflight_refusal_json(refusal: &Refusal) -> Value {
    let mut body = json!({"code": refusal.code()});
    match refusal {
        Refusal::HomeNotSwitched { home_member } => body["home_member"] = json!(home_member),
        Refusal::ApprovalsCapabilityMissing { capability } => {
            body["capability"] = json!(capability);
        }
        Refusal::SenderCapabilityMissing { module } => {
            body["module"] = json!(module);
            body["capability"] = json!(preflight::REQUIRED_SENDER_CAPABILITY);
        }
        Refusal::AppsFeatureMissing {
            kind,
            feature,
            name,
        } => {
            body["kind"] = json!(kind);
            body["feature"] = json!(feature);
            if let Some(name) = name {
                body["name"] = json!(name);
            }
        }
        Refusal::FleetDeliveryNotReady { computer } => body["computer"] = json!(computer),
        Refusal::SyncNotLive { computer } => body["computer"] = json!(computer),
        Refusal::ReadersUnconfirmed { readers } => body["readers"] = json!(readers),
        Refusal::StoreError
        | Refusal::RemoteSetupIncomplete
        | Refusal::SecretsSyncDisabled
        | Refusal::AppsUnreadable
        | Refusal::AppsNotSeen => {}
    }
    body
}

/// A readiness refusal as the start op answers it, in the route's `code/class` shape.
/// A refusal another computer's operator must clear names it as the remedy member.
fn preflight_refusal(refusal: &Refusal) -> AdminOutcome {
    let member = match refusal {
        Refusal::HomeNotSwitched {
            home_member: member,
        }
        | Refusal::FleetDeliveryNotReady {
            computer: Some(member),
        }
        | Refusal::SyncNotLive { computer: member } => Some(member.as_str()),
        _ => None,
    };
    let outcome = refused(refusal.code(), refusal.class(), member);
    match (refusal.detail(), refusal) {
        // The name is last, because it may contain spaces.
        (
            Some(detail),
            Refusal::AppsFeatureMissing {
                name: Some(name), ..
            },
        ) => outcome.with_detail(&format!("{detail} name={name}")),
        (Some(detail), _) => outcome.with_detail(&detail),
        (None, _) => outcome,
    }
}

fn switch_refusal_json(refusal: &SecretSwitchRefusal) -> Value {
    let mut body = json!({"code": refusal.code()});
    match refusal {
        SecretSwitchRefusal::BatchTooLarge { mappable } => body["mappable"] = json!(mappable),
        SecretSwitchRefusal::InventoryChanged { ids, role_changed } => {
            body["grant_ids"] = json!(ids);
            body["role_changed"] = json!(role_changed);
        }
        _ => {}
    }
    body
}

fn switch_refusal(refusal: &SecretSwitchRefusal) -> AdminOutcome {
    let outcome = refused(refusal.code(), "permanent", None);
    match refusal {
        SecretSwitchRefusal::BatchTooLarge { mappable } => {
            outcome.with_detail(&format!("mappable={mappable}"))
        }
        SecretSwitchRefusal::InventoryChanged {
            role_changed: true, ..
        } => outcome.with_detail("role_changed"),
        SecretSwitchRefusal::InventoryChanged { ids, .. } => {
            outcome.with_detail(&format!("grant_ids={}", ids.join(",")))
        }
        _ => outcome,
    }
}

/// One qualifying legacy grant as the operator reviews it. No secret value is part of
/// an inventory entry: the subject names the secret, never its material.
fn entry_json(entry: &SwitchInventoryEntry) -> Value {
    let mut row = json!({
        "table": entry.table,
        "grant_id": entry.grant_id,
        "holder": entry.holder,
        "subject": entry.subject,
        "destination": entry.destination,
        "methods": entry.methods,
    });
    match &entry.outcome {
        SwitchOutcome::Mapped { display_name } => {
            row["mapped"] = json!(true);
            row["display_name"] = json!(display_name);
        }
        SwitchOutcome::Unmappable { reason } => {
            row["mapped"] = json!(false);
            row["reason"] = json!(reason);
        }
    }
    row
}

/// The re-approval card a start leaves for the Approvals feed to file: its kind, its
/// deadline, and the grants it re-approves (the mapped entries, in inventory order).
fn card_json(card: SwitchCard, entries: &[SwitchInventoryEntry]) -> Value {
    let (kind, records, deadline_ms) = match card {
        SwitchCard::None => ("none", 0, None),
        SwitchCard::Single { deadline_ms } => ("single", 1, Some(deadline_ms)),
        SwitchCard::Batch {
            records,
            deadline_ms,
        } => ("batch", records, Some(deadline_ms)),
    };
    let rows: Vec<&str> = entries
        .iter()
        .filter(|entry| entry.is_mapped())
        .map(|entry| entry.grant_id.as_str())
        .collect();
    json!({"kind": kind, "records": records, "deadline_ms": deadline_ms, "rows": rows})
}

fn plan_json(
    report: &mut Value,
    role: SwitchRole,
    entries: &[SwitchInventoryEntry],
    card: SwitchCard,
) {
    report["role"] = json!(role);
    report["permissions"] = entries.iter().map(entry_json).collect();
    report["card"] = card_json(card, entries);
}

fn data_step_json(step: &SecretSwitchDataStep) -> Value {
    json!({
        "secret_grants": step.retired.secret_grants,
        "secret_flow_grants": step.retired.secret_flow_grants,
        "flow_entry_grants": step.retired.flow_entry_grants,
    })
}

impl AdminSurface {
    fn switch_machine(&self) -> Option<String> {
        self.fleet_machine.clone()
    }

    async fn switch_preflight(
        &self,
        confirmed: BTreeSet<String>,
        deadline: Instant,
    ) -> Preflight {
        let readiness = preflight::gather(preflight::Inputs {
            store: Arc::clone(self.engine.store()),
            outbound: self.home.outbound(),
            outgoing: &self.sync_outgoing,
            confirmed_readers: confirmed,
            budget: self.federation_budget,
            deadline: Some(deadline),
        })
        .await;
        preflight::check(&readiness)
    }

    /// The live heads, or `None` when they can't be read before `deadline`.
    async fn switch_heads(&self, deadline: Instant) -> Option<Vec<VerifiedHead>> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        live_heads(self.home.outbound()?, left).await
    }

    /// Report what a start would do, writing nothing: the readiness checks' outcome,
    /// every installed reader and whether it was confirmed, each other paired vault's
    /// mode, and the inventory with each permission mapped or not and the card's rows.
    /// The report lists the first refusal a start would answer with; `ready` is true
    /// when there is none.
    pub(super) async fn secret_switch_dry_run(
        &self,
        readers: Vec<String>,
        deadline: Instant,
    ) -> AdminOutcome {
        let confirmed = match confirmed_readers(readers) {
            Ok(confirmed) => confirmed,
            Err(refusal) => return refusal,
        };
        let readers: Vec<Value> = READERS
            .iter()
            .map(|(id, sentence)| {
                json!({"id": id, "sentence": sentence, "confirmed": confirmed.contains(*id)})
            })
            .collect();
        let mut report = json!({
            "ready": false,
            "switched": false,
            "catch_up": null,
            "holder": null,
            "refusal": null,
            "peers": [],
            "readers": readers,
            "role": null,
            "permissions": null,
            "card": null,
        });
        let refusal = match self.switch_preflight(confirmed, deadline).await {
            Preflight::Complete { catch_up, peers } => {
                report["switched"] = json!(true);
                report["catch_up"] = json!(catch_up.as_str());
                report["peers"] = peers_json(&peers);
                report["refusal"] = json!({"code": "already_switched"});
                return AdminOutcome::Ok(report);
            }
            Preflight::Ready { holder, peers } => {
                report["holder"] = json!(holder);
                report["peers"] = peers_json(&peers);
                None
            }
            Preflight::Refused { refusal, peers } => {
                report["peers"] = peers_json(&peers);
                Some(preflight_refusal_json(&refusal))
            }
        };
        let planned = match (self.switch_machine(), self.switch_heads(deadline).await) {
            (None, _) => Err(json!({"code": "machine_id_unavailable"})),
            (_, None) => Err(json!({"code": "agent_heads_unavailable"})),
            (Some(machine), Some(heads)) => {
                let store = Arc::clone(self.engine.store());
                let now = crate::secret_phone::wall_now_ms();
                match tokio::task::spawn_blocking(move || {
                    FleetRecordGuard::new(machine).plan_secret_switch(&store, now, &heads)
                })
                .await
                {
                    Ok(Ok(Ok(plan))) => {
                        plan_json(&mut report, plan.role, &plan.entries, plan.card);
                        Ok(())
                    }
                    Ok(Ok(Err(refusal))) => Err(switch_refusal_json(&refusal)),
                    Ok(Err(_)) | Err(_) => Err(json!({"code": "store_error"})),
                }
            }
        };
        let refusal = refusal.or(planned.err());
        report["ready"] = json!(refusal.is_none());
        report["refusal"] = refusal.unwrap_or(Value::Null);
        AdminOutcome::Ok(report)
    }

    /// Run the readiness checks, read the live heads, prepare the switch and commit it.
    /// Any refusal leaves no run open: preparation writes nothing when it refuses, an
    /// `inventory_changed` commit discards its own run, and any other failed commit is
    /// followed by discarding the open run here. On success the mode is `fleet`, the old
    /// grant rows are retired, and the re-approval card waits for the Approvals pass,
    /// which this op wakes but does not wait for. Nothing is prepared after `deadline`; what
    /// began before it is finished.
    pub(super) async fn secret_switch_start(
        &self,
        readers: Vec<String>,
        deadline: Instant,
    ) -> AdminOutcome {
        let confirmed = match confirmed_readers(readers) {
            Ok(confirmed) => confirmed,
            Err(refusal) => return refusal,
        };
        match self.switch_preflight(confirmed, deadline).await {
            Preflight::Complete { .. } => {
                return switch_refusal(&SecretSwitchRefusal::AlreadySwitched)
            }
            Preflight::Refused { refusal, .. } => return preflight_refusal(&refusal),
            Preflight::Ready { .. } => {}
        }
        let Some(machine) = self.switch_machine() else {
            return refused("machine_id_unavailable", "permanent", None);
        };
        let heads_unavailable = || refused("agent_heads_unavailable", "transient", None);
        let Some(heads) = self.switch_heads(deadline).await else {
            return heads_unavailable();
        };
        let store = Arc::clone(self.engine.store());
        let switched = tokio::task::spawn_blocking(move || {
            // The list may have come at the last moment, or this task may have waited for a
            // thread. Whoever asked could be gone by the time a start from now on ends.
            if Instant::now() >= deadline {
                return Ok(None);
            }
            let guard = FleetRecordGuard::new(machine);
            let now = crate::secret_phone::wall_now_ms();
            let preparation = match guard.prepare_secret_switch(&store, now, &heads)? {
                Ok(preparation) => preparation,
                Err(refusal) => return Ok(Some(Err(refusal))),
            };
            let at = u64::try_from(now)
                .map_err(|_| StoreOpError::Store("switch commit time is negative".into()))?;
            let committed = guard.commit_secret_switch(&store, &preparation.run_id, at);
            if !matches!(
                committed,
                Ok(Ok(_)) | Ok(Err(SecretSwitchRefusal::InventoryChanged { .. }))
            ) {
                guard.discard_open_secret_switch_runs(&store, at)?;
            }
            Ok(Some(committed?.map(|step| (preparation, step))))
        })
        .await;
        let (preparation, step) = match switched {
            Ok(Ok(Some(Ok(switched)))) => switched,
            Ok(Ok(Some(Err(refusal)))) => return switch_refusal(&refusal),
            // A list too late to start with counts as none.
            Ok(Ok(None)) => return heads_unavailable(),
            Ok(Err(error)) => return store_err(error),
            Err(_) => return store_err(StoreOpError::Store("secret switch task failed".into())),
        };
        if let Some(cards) = self.phone_requests.get() {
            cards.wake_card_pass();
        }
        let mut report = json!({
            "switched": true,
            "run_id": preparation.run_id,
            "retired": data_step_json(&step),
            "consumed_requests": step.consumed_requests,
            "card_filing": "approvals_feed",
        });
        plan_json(
            &mut report,
            preparation.role,
            &preparation.entries,
            preparation.card,
        );
        AdminOutcome::Ok(report)
    }
}
