//! The daemon's answer to the supervisor's health check: the vault's health snapshot,
//! hub reachability, recovery warnings, open account requests and usage counters mapped onto the subc
//! health-report wire shape.

use std::{sync::Arc, time::Duration};

use cortexkit_causes::{Cause, Causes, MAX_CAUSES};
use credentials_core::health::VaultHealth;
use serde_json::json;
use subc_protocol::session::{HealthAnswer, HealthReport, HealthStatus, ModuleControlResponse};

use crate::causes::{code, fact, Code};
use crate::federation::sync_status::HealthNotice;
use crate::hub_nats;
use crate::read_surface::{HealthSnapshot, ReadSurface};

/// Only fixed catalog causes go on the translated path. Keep names, paths and other
/// operator diagnostics in the original report, which older readers still use.
pub(crate) fn answer(
    report: HealthReport,
    causes: impl IntoIterator<Item = Cause>,
) -> HealthAnswer {
    let rows: Vec<_> = causes.into_iter().take(MAX_CAUSES).collect();
    let causes = (!rows.is_empty()).then(|| Causes::new(rows).expect("bounded health causes"));
    HealthAnswer::new(report).with_causes(causes)
}

fn vault_problems(health: &VaultHealth, codes: &mut Vec<Code>) {
    // A stalled snapshot may describe old problems that have already cleared.
    if health.refresher_stalled {
        codes.push(code!("vault_stalled"));
    } else if health.fenced_out {
        codes.push(code!("writer_changed"));
    } else if !health.store_readable {
        codes.push(code!("store_unreadable"));
    } else {
        if health.corrupt > 0 {
            codes.push(code!("saved_item_unreadable"));
        }
        if health.needs_reauth > 0 {
            codes.push(code!("needs_sign_in"));
        }
        if let Some(end) = health.earliest_token_end {
            codes.push(if end.ended {
                code!("claude_ended")
            } else {
                code!("claude_ending")
            });
        }
        if health.failing_renewals > 0 {
            codes.push(code!("renewal_failing"));
        }
        if health.overdue_intents > 0 {
            codes.push(code!("renewal_delayed"));
        }
    }
}

/// English advice for readers that don't translate health causes.
fn sentence_for_other_states(
    health: &credentials_core::health::VaultHealth,
    bus: Option<&str>,
) -> &'static str {
    if health.refresher_stalled {
        "The vault stopped checking itself. Restart it: `ck module restart claustrum`"
    } else if health.fenced_out {
        "Another program took over the vault's data, so this vault saves nothing any more. \
         Restart it: `ck module restart claustrum`"
    } else if !health.store_readable {
        "The vault can't read its data. Check that the disk isn't full, then restart the vault: \
         `ck module restart claustrum`"
    } else if health.token_ends_soon > 0 {
        "A Claude login ends soon. To see which one, run `ck auth status`"
    } else if health.overdue_intents > 0 {
        "The renewal of a login was cut off. Restart the vault, and it says whether you have to \
         sign in again: `ck module restart claustrum`"
    } else if bus.is_some_and(|bus| bus.contains("bus_unreachable")) {
        "Your computers can't share right now. Changes may take longer to reach your other \
         computers. If this continues, run `ck doctor`"
    } else {
        "Some permissions you already gave are on hold. The vault is checking which ones you \
         revoked while it was off. If this continues, run `ck doctor`"
    }
}

/// Map the wire-agnostic core [`VaultHealth`] onto the subc health-report wire
/// shape. Readers take the next step from `summary`; `detail` is operator text
/// with no next-step command. `bus` names what the vault could not do over the bus.
fn base_report(health: &VaultHealth, bus: Option<&str>) -> HealthReport {
    use credentials_core::health::VaultHealthStatus;
    let status = match health.status {
        VaultHealthStatus::Ok if bus.is_none() => HealthStatus::Ok,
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
    } else if health.needs_reauth > 0
        || health.corrupt > 0
        || health.token_ends_soon > 0
        || health.failing_renewals > 0
    {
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
    for suffix in [overdue.as_deref(), bus].into_iter().flatten() {
        match &mut detail {
            Some(detail) => {
                detail.push_str("; ");
                detail.push_str(suffix);
            }
            None => detail = Some(suffix.to_string()),
        }
    }
    if status != HealthStatus::Ok && summary.is_none() {
        summary = Some(sentence_for_other_states(health, bus).into());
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
        });
        if let (Some(target), Some(source)) = (metrics.as_object_mut(), counted.as_object()) {
            for (k, v) in source {
                target.insert(k.clone(), v.clone());
            }
        }
        if let (Some(count), Some(target)) = (health.open_intents, metrics.as_object_mut()) {
            target.insert("openIntents".to_string(), json!(count));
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
    HealthReport {
        status,
        detail,
        metrics: Some(metrics),
        summary,
    }
}

#[cfg(test)]
pub(crate) fn health_report(health: &VaultHealth, bus: Option<&str>) -> ModuleControlResponse {
    base_report(health, bus).into()
}

// THRESHOLD: how long after its start the vault says `ok` although logins are over at their
// end. `ck upgrade` waits up to 3 minutes for a module that said `ok` before the update, and
// takes the update back if it doesn't say so again. A version that learns to notice such logins
// would otherwise fail on every computer that has one, although it serves all the others.
const OVER_AT_END_QUIET_LIMIT: Duration = Duration::from_secs(10 * 60);

/// Leave the status at `ok` for that time. The report names the logins all the same.
fn quiet_after_start(
    report: &mut HealthReport,
    health: &credentials_core::health::VaultHealth,
    uptime: Duration,
) {
    if uptime < OVER_AT_END_QUIET_LIMIT && health.only_logins_over_at_end() {
        report.status = HealthStatus::Ok;
    }
}

/// The whole answer to one probe. It is built from the cached snapshot and from counters
/// in memory; it never opens the store, so a stalled store can't delay it.
pub(crate) fn probe_report(surface: &ReadSurface) -> HealthAnswer {
    let snapshot = surface.health_snapshot_for_probe();
    let (mut report, causes) = report_for(surface, &snapshot);
    add_sync_health(&mut report, snapshot.sync_notice, snapshot.sync_setting);
    answer(report, causes)
}

pub(crate) fn health_report_with_usage(surface: &ReadSurface) -> ModuleControlResponse {
    report_for(surface, &surface.health_snapshot_for_probe())
        .0
        .into()
}

fn report_for(surface: &ReadSurface, snapshot: &HealthSnapshot) -> (HealthReport, Vec<Cause>) {
    use hub_nats::HubHealthStatus;

    let hub = snapshot.hub;
    let hub_detail = match hub {
        Some(HubHealthStatus::Unreachable(Some(reason))) => {
            Some(format!("bus_unreachable (hub: {})", reason.as_str()))
        }
        Some(HubHealthStatus::Unreachable(None)) => Some("bus_unreachable (hub)".to_string()),
        Some(HubHealthStatus::NotSetUp | HubHealthStatus::Moving) | None => None,
    };
    // While these are unread the vault refuses permissions given on an approval card.
    let removals = surface
        .store()
        .grant_revoke_barrier()
        .overdue()
        .then_some("permission_removals_unread");
    let reasons = [hub_detail.as_deref(), removals]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let mut report = base_report(
        &snapshot.vault,
        (!reasons.is_empty()).then(|| reasons.join("; ")).as_deref(),
    );
    if reasons.is_empty() {
        quiet_after_start(&mut report, &snapshot.vault, surface.uptime());
    }
    let mut codes = Vec::new();
    let mut recovery = Vec::new();
    if let HealthReport {
        status,
        detail,
        metrics: Some(metrics),
        summary,
    } = &mut report
    {
        let requests = surface.open_account_requests();
        // Beside a failure the text would read as its reason, so a failing vault keeps
        // its own report.
        let visible = requests.filter(|_| *status != HealthStatus::Failing);
        if let Some(open) = visible {
            codes.extend(open.warnings().map(|(code, _, _)| code));
        }
        vault_problems(&snapshot.vault, &mut codes);
        if hub_detail.is_some() {
            codes.push(code!("bus_unreachable"));
        }
        if removals.is_some() {
            codes.push(code!("grant_revocations_pending"));
        }
        // A sync failure can become the summary. Recovery details by themselves
        // never change the status, so they come after it.
        if let Some(HealthNotice::Degraded { code, .. }) = snapshot.sync_notice {
            codes.push(code);
        }
        if *status != HealthStatus::Failing && surface.store().connected_devices_update_needed() {
            *status = HealthStatus::Degraded;
            codes.push(code!("connected_devices_update_needed"));
            let advice = credentials_core::contract::CONNECTED_DEVICES_UPDATE_ADVICE;
            match detail {
                Some(detail) => {
                    detail.push_str("; ");
                    detail.push_str(advice);
                }
                None => *detail = Some(advice.into()),
            }
        }
        let text = visible.and_then(|open| open.text());
        if let Some(text) = text {
            *status = HealthStatus::Degraded;
            // The summary has room for one next step. The advice it held moves to the
            // detail, which never has a command in backticks.
            if let Some(advice) = summary.replace(text) {
                let advice = advice.replace('`', "");
                *detail = Some(match detail.take() {
                    Some(detail) => format!("{advice}; {detail}"),
                    None => advice,
                });
            }
        }
        for (cause, suffix) in surface.recovery_health_details() {
            recovery.push(cause);
            match detail {
                Some(detail) => {
                    detail.push_str("; ");
                    detail.push_str(&suffix);
                }
                None => *detail = Some(suffix.into_owned()),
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
        metrics.insert(
            "watchesRefusedForRoom".to_string(),
            json!(surface.watches.refused_for_room()),
        );
        if let Some(open) = requests {
            metrics.insert("accountRequestsOpen".to_string(), json!(open.total()));
        }
        let hub_metric = match hub {
            Some(HubHealthStatus::NotSetUp) => Some("not_set_up"),
            Some(HubHealthStatus::Moving) => Some("moving"),
            _ => None,
        };
        if let Some(hub_metric) = hub_metric {
            metrics.insert("hub".to_string(), json!(hub_metric));
        }
    }
    let causes = codes.into_iter().map(fact).chain(recovery).collect();
    (report, causes)
}

/// Sync advice comes after sign-in and account advice, so the summary still has just
/// one next step. As with account warnings, moved advice loses its command backticks.
fn add_sync_health(report: &mut HealthReport, notice: Option<HealthNotice>, setting: Option<&str>) {
    let HealthReport {
        status,
        detail,
        summary,
        ..
    } = report;
    let sync_detail = match notice {
        Some(HealthNotice::Degraded { advice, .. }) => {
            if *status == HealthStatus::Ok {
                *status = HealthStatus::Degraded;
            }
            if summary.is_none() && *status != HealthStatus::Failing {
                *summary = Some(advice.to_string());
                None
            } else {
                Some(advice.replace('`', ""))
            }
        }
        Some(HealthNotice::WaitingForKey) => {
            Some("saved keys aren't syncing with a paired computer yet".to_string())
        }
        None => None,
    };
    for suffix in [sync_detail.as_deref(), setting].into_iter().flatten() {
        match detail {
            Some(detail) => {
                detail.push_str("; ");
                detail.push_str(suffix);
            }
            None => *detail = Some(suffix.to_string()),
        }
    }
}

/// Spawn the background task that keeps the cached health snapshot current. It
/// ticks on [`crate::HEALTH_REFRESH_INTERVAL`] and recomputes off the probe path, so the
/// channel-0 `health.check` reply is always a cheap in-memory read of the last
/// computed snapshot: the reply must not do live store work.
pub(crate) fn spawn_health_refresher(
    surface: Arc<ReadSurface>,
    hub: Arc<hub_nats::HubHealth>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(crate::HEALTH_REFRESH_INTERVAL);
        // Skip missed ticks rather than bursting to catch up if a scan ran long.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let surface = Arc::clone(&surface);
            let hub = hub.sample(tokio::time::Instant::now());
            if tokio::task::spawn_blocking(move || surface.refresh_health_with_hub(hub))
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use crate::causes::{code, Code};
    use std::time::Duration;

    use credentials_core::audit::{AuditCtx, AuditOp};

    #[tokio::test(start_paused = true)]
    async fn unread_permission_removals_degrade_health_after_a_minute_and_clear() {
        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(77);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        surface.refresh_health();
        let report = || serde_json::to_value(super::probe_report(&surface)).unwrap();
        let healthy = report();
        assert_eq!(healthy["status"], "ok");
        assert!(healthy.get("causes").is_none());

        let barrier = store.grant_revoke_barrier();
        barrier.arm();
        tokio::time::advance(Duration::from_secs(30)).await;
        // Reaching the bus without draining it keeps the first time.
        let binding = barrier.bind("box_a").unwrap();
        tokio::time::advance(Duration::from_millis(29_999)).await;
        assert_eq!(report(), healthy);
        tokio::time::advance(Duration::from_millis(1)).await;
        let degraded = report();
        assert_eq!(degraded["status"], "degraded");
        assert_eq!(degraded["detail"], "permission_removals_unread");
        assert_eq!(
            degraded["summary"],
            "Some permissions you already gave are on hold. The vault is checking which ones \
             you revoked while it was off. If this continues, run `ck doctor`"
        );
        assert_eq!(
            degraded["causes"],
            serde_json::json!([{"code":"grant_revocations_pending", "group":"wait"}])
        );
        assert_eq!(degraded["metrics"], healthy["metrics"]);

        barrier.drained(&binding);
        assert_eq!(report(), healthy);
        // A different account starts its own minute.
        barrier.bind("box_b").unwrap();
        assert_eq!(report(), healthy);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(report()["detail"], "permission_removals_unread");
    }

    #[test]
    fn health_causes_use_only_current_facts_and_never_include_credential_ids() {
        use credentials_core::health::{EarliestTokenEnd, VaultHealth};
        use subc_protocol::session::{HealthAnswer, HealthReport, HEALTH_CAUSES_MAX_BYTES};
        let mut h = VaultHealth::summarize(&[], 0, false);
        h.needs_reauth = 1;
        h.needs_reauth_ids.push("apikey:private-label".into());
        h.corrupt = 1;
        h.failing_renewals = 1;
        h.overdue_intents = 1;
        h.token_ends_soon = 1;
        h.earliest_token_end = Some(EarliestTokenEnd {
            ended: false,
            ends_at_ms: 10,
        });
        fn problems(health: &VaultHealth) -> Vec<Code> {
            let mut codes = Vec::new();
            super::vault_problems(health, &mut codes);
            codes
        }
        assert_eq!(
            problems(&h),
            [
                "saved_item_unreadable",
                "needs_sign_in",
                "claude_ending",
                "renewal_failing",
                "renewal_delayed"
            ]
        );
        h.earliest_token_end.as_mut().unwrap().ended = true;
        let mut codes = problems(&h);
        assert_eq!(codes[2], "claude_ended");
        codes.extend([
            code!("bus_unreachable"),
            code!("sync_failed"),
            code!("recovery_write_failed"),
            code!("earlier_recovery_key"),
        ]);
        let expected: Vec<_> = codes
            .iter()
            .map(|code| code.as_str())
            .take(cortexkit_causes::MAX_CAUSES)
            .collect();
        let wire = serde_json::to_vec(&super::answer(
            HealthReport::ok(),
            codes.into_iter().map(super::fact),
        ))
        .unwrap();
        let answer: HealthAnswer = serde_json::from_slice(&wire).unwrap();
        let causes = answer.causes().unwrap();
        assert_eq!(
            causes
                .as_slice()
                .iter()
                .map(|cause| cause.code.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        let body = serde_json::to_string(causes).unwrap();
        assert!(body.len() <= HEALTH_CAUSES_MAX_BYTES);
        assert!(!body.contains("private-label"));
        h.mark_refresher_stalled();
        assert_eq!(problems(&h), ["vault_stalled"]);
        assert_eq!(problems(&VaultHealth::unreadable()), ["store_unreadable"]);
        assert_eq!(
            problems(&VaultHealth::summarize(&[], 0, true)),
            ["writer_changed"]
        );
    }

    #[test]
    fn health_codes_prioritize_sign_in_then_sync_then_recovery_and_clear() {
        let (surface, store, db, _root) = crate::tests::tmp_surface_with_store(78);
        let codes = || {
            let report = super::probe_report(&surface);
            let mut rows = Vec::new();
            if let Some(causes) = report.causes() {
                causes.check().unwrap();
                rows.extend(causes.as_slice().iter().map(|cause| cause.code.clone()));
            }
            rows
        };
        surface.update_recovery_health_details(true, None, true);
        let sql = rusqlite::Connection::open(db).unwrap();
        sql.execute(
            "INSERT INTO sync_conditions (fingerprint, stream_key, reason, count, active)
             VALUES ('', '', 'update_needed', 1, 1)",
            [],
        )
        .unwrap();
        surface.refresh_health();
        assert_eq!(
            codes(),
            ["needs_sign_in", "sync_update_needed", "recovery_key_absent"]
        );
        sql.execute("DELETE FROM sync_conditions", []).unwrap();
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        surface.refresh_health();
        assert_eq!(codes(), ["recovery_key_absent"]);
        surface.update_recovery_health_details(false, None, true);
        assert!(codes().is_empty());
    }

    /// `ck upgrade` takes an update back if a vault that said `ok` before doesn't say so
    /// within three minutes after it.
    #[test]
    fn logins_over_at_their_end_degrade_the_vault_only_ten_minutes_after_its_start() {
        use credentials_core::health::{VaultHealth, VaultHealthStatus};
        use subc_protocol::session::HealthStatus;

        let mut ended = VaultHealth::summarize(&[], 0, false);
        ended.status = VaultHealthStatus::Degraded;
        ended.credentials_total = 1;
        ended.needs_reauth = 1;
        ended.over_at_end = 1;
        ended.needs_reauth_ids = vec!["oauth:digitalocean".into()];
        let mut refused_too = ended.clone();
        refused_too.needs_reauth = 2;
        let mut corrupt_too = ended.clone();
        corrupt_too.corrupt = 1;

        let report = |health: &VaultHealth, uptime| {
            let mut report = super::base_report(health, None);
            super::quiet_after_start(&mut report, health, uptime);
            // The login is named from the start.
            assert!(report.summary.unwrap().contains("oauth:digitalocean"));
            report.status
        };
        let last = Duration::from_secs(600) - Duration::from_millis(1);
        for early in [Duration::ZERO, last] {
            assert_eq!(report(&ended, early), HealthStatus::Ok);
            assert_eq!(report(&refused_too, early), HealthStatus::Degraded);
            assert_eq!(report(&corrupt_too, early), HealthStatus::Degraded);
        }
        let after = Duration::from_secs(600);
        assert_eq!(report(&ended, after), HealthStatus::Degraded);
    }
}
