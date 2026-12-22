//! The daemon's answer to the supervisor's health check: the vault's health snapshot,
//! hub reachability, recovery warnings and usage counters mapped onto the subc
//! health-report wire shape.

use serde_json::json;
use subc_protocol::session::{HealthStatus, ModuleControlResponse};

use crate::hub_nats;
use crate::read_surface::ReadSurface;

/// Map the wire-agnostic core [`VaultHealth`] onto the subc health-report wire
/// shape. Readers take the next step from `summary`; `detail` is operator text
/// with no next-step command.
pub(crate) fn health_report(
    health: &credentials_core::health::VaultHealth,
    hub: Option<&str>,
) -> ModuleControlResponse {
    use credentials_core::health::VaultHealthStatus;
    let status = match health.status {
        VaultHealthStatus::Ok if hub.is_none() => HealthStatus::Ok,
        VaultHealthStatus::Ok => HealthStatus::Degraded,
        VaultHealthStatus::Degraded => HealthStatus::Degraded,
        VaultHealthStatus::Failing => HealthStatus::Failing,
    };
    let overdue = (health.status == VaultHealthStatus::Degraded && health.overdue_intents > 0)
        .then(|| {
            format!(
                "{} overdue refresh intent(s) [{}]",
                health.overdue_intents,
                health.overdue_intent_ids.join(", ")
            )
        });
    let mut summary = None;
    let mut detail = if health.refresher_stalled {
        Some(
            "health refresher stalled: the background snapshot task stopped updating \
             (wedged or panicked); serving a possibly-stale snapshot, restart the daemon"
                .to_string(),
        )
    } else if health.fenced_out {
        Some(
            "fenced out by a newer writer: this daemon lost the single-writer lease \
             (find the other writer)"
                .to_string(),
        )
    } else if !health.store_readable {
        Some("store unreadable: cannot serve any credential (check disk / lease)".to_string())
    } else if health.needs_reauth > 0 || health.corrupt > 0 || health.token_ends_soon > 0 {
        let advice = crate::health_summary::needs_action_summary(health);
        if advice.is_empty() {
            // An ending-soon id can be too long for even the shortest advice.
            Some(format!(
                "{} Claude login token(s) ending soon",
                health.token_ends_soon
            ))
        } else {
            summary = Some(advice);
            None
        }
    } else {
        None
    };
    for suffix in [overdue.as_deref(), hub].into_iter().flatten() {
        match &mut detail {
            Some(detail) => {
                detail.push_str("; ");
                detail.push_str(suffix);
            }
            None => detail = Some(suffix.to_string()),
        }
    }
    // The counts are OMITTED when the store could not be read, rather than reported as
    // zero.
    //
    // Zero is what an empty vault reports, so a consumer plotting `active` cannot tell
    // "no credentials" from "could not count credentials" and draws a clean line either
    // way. The provenance is available -- `storeReadable` is false in the same object,
    // and `detail` names the reason -- but that requires the consumer to correlate two
    // fields, and nothing makes it. Omission does: a field that is absent cannot be
    // plotted as a value, so the bad reading becomes impossible instead of merely
    // avoidable.
    //
    // The flags stay present in both cases, because they are measurements about the
    // daemon rather than about the store, and they remain true when the store is
    // unreadable.
    let mut metrics = json!({
        "storeReadable": health.store_readable,
        "fencedOut": health.fenced_out,
        "refresherStalled": health.refresher_stalled,
    });
    if health.store_readable {
        let counted = json!({
            "credentialsTotal": health.credentials_total,
            "active": health.active,
            "needsReauth": health.needs_reauth,
            "retired": health.retired,
            "corrupt": health.corrupt,
            "needsReauthIds": health.needs_reauth_ids,
            "tokenEndsSoon": health.token_ends_soon,
            "tokenEndsSoonIds": health.token_ends_soon_ids,
            "retiredIds": health.retired_ids,
            "corruptIds": health.corrupt_ids,
            "openIntents": health.open_intents,
        });
        if let (Some(target), Some(source)) = (metrics.as_object_mut(), counted.as_object()) {
            for (k, v) in source {
                target.insert(k.clone(), v.clone());
            }
        }
        // The witness needs the sequence and the row MAC as one atomic observation.
        // Omitting either half would let a sequence-only comparison miss a truncated
        // tail that was replaced by fresh legitimate appends at the same sequence.
        if let (Some(seq), Some(entry_mac)) = (&health.audit_seq, &health.audit_tip_mac) {
            if let Some(target) = metrics.as_object_mut() {
                target.insert("auditSeq".to_string(), json!(seq));
                target.insert("auditTipMac".to_string(), json!(entry_mac));
            }
        }
    }
    ModuleControlResponse::HealthCheck {
        status,
        detail,
        metrics: Some(metrics),
        summary,
    }
}

pub(crate) fn health_report_with_usage(surface: &ReadSurface) -> ModuleControlResponse {
    use hub_nats::HubHealthStatus;

    let (health, hub) = surface.health_snapshot_with_hub();
    let hub_detail = match hub {
        Some(HubHealthStatus::Unreachable(Some(reason))) => {
            Some(format!("bus_unreachable (hub: {})", reason.as_str()))
        }
        Some(HubHealthStatus::Unreachable(None)) => Some("bus_unreachable (hub)".to_string()),
        Some(HubHealthStatus::NotSetUp | HubHealthStatus::Moving) | None => None,
    };
    let mut report = health_report(&health, hub_detail.as_deref());
    if let ModuleControlResponse::HealthCheck {
        detail,
        metrics: Some(metrics),
        ..
    } = &mut report
    {
        for suffix in surface.recovery_health_details() {
            match detail {
                Some(detail) => {
                    detail.push_str("; ");
                    detail.push_str(suffix);
                }
                None => *detail = Some(suffix.to_string()),
            }
        }
        let metrics = metrics.as_object_mut().expect("health metrics object");
        metrics.extend(
            surface
                .usage
                .metrics()
                .as_object()
                .expect("usage metrics object")
                .clone(),
        );
        let hub_metric = match hub {
            Some(HubHealthStatus::NotSetUp) => Some("not_set_up"),
            Some(HubHealthStatus::Moving) => Some("moving"),
            _ => None,
        };
        if let Some(hub_metric) = hub_metric {
            metrics.insert("hub".to_string(), json!(hub_metric));
        }
    }
    report
}
