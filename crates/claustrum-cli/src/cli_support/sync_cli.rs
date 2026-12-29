use super::super::{
    commit_admin, resolve_store_key, store_path, CliError, FlagSpec, GlobalArgs, ParsedOptions,
};
use super::report::{reportln, requiredln};
use credentials_core::{
    admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V1},
    federation::is_lower_hex_16_bytes,
    store::{
        StoreOpError, SyncResolve, SyncResolveCandidate, SyncStatus, SYNC_HANDOVER_UNAVAILABLE,
    },
};

pub(crate) fn flag_spec(verb: &str) -> FlagSpec {
    match verb {
        "status" => (&[], &["--json"]),
        "resolve" => (&["--id", "--keep", "--candidates"], &[]),
        "clear" => (&["--peer", "--reason"], &[]),
        _ => (&[], &[]),
    }
}

fn candidate(pair: &str) -> Option<SyncResolveCandidate> {
    let (item_id, version) = pair.split_once(':')?;
    if !version.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(SyncResolveCandidate {
        item_id: item_id.into(),
        version: version.parse().ok()?,
    })
}

fn invalid_pick() -> CliError {
    CliError::Usage(
        "invalid_params: expected a sync selector, lowercase hex item id, and optional sorted id:version pairs".into(),
    )
}

fn operation(args: &[String], opts: &ParsedOptions) -> Result<Option<AdminOpBody>, CliError> {
    let v = ADMIN_OP_SCHEMA_V1;
    match args.first().map(String::as_str) {
        Some("status") => Ok(None),
        Some("resolve") => {
            let pick = SyncResolve {
                id: opts.required("--id")?,
                keep: opts.required("--keep")?,
                candidates: opts
                    .optional("--candidates")
                    .map(|pairs| {
                        pairs
                            .split(',')
                            .map(candidate)
                            .collect::<Option<Vec<_>>>()
                            .ok_or_else(invalid_pick)
                    })
                    .transpose()?,
            };
            if !pick.is_valid() {
                return Err(invalid_pick());
            }
            Ok(Some(pick.into()))
        }
        Some("clear") => {
            let peer = opts.required("--peer")?;
            let reason = opts.required("--reason")?;
            if !is_lower_hex_16_bytes(&peer) || reason != SYNC_HANDOVER_UNAVAILABLE {
                return Err(CliError::Usage(
                    "invalid_params: expected a fingerprint and handover_unavailable".into(),
                ));
            }
            Ok(Some(AdminOpBody::SyncClearCondition { v, peer, reason }))
        }
        _ => Err(CliError::Usage(
            "a sync subcommand is required; see `ck auth sync --help`".into(),
        )),
    }
}

pub(crate) fn guard_args(args: &[String], opts: &ParsedOptions) -> Result<(), CliError> {
    operation(args, opts).map(|_| ())
}

pub(crate) fn cmd(
    global: &GlobalArgs,
    args: &[String],
    opts: &ParsedOptions,
) -> Result<(), CliError> {
    if let Some(op) = operation(args, opts)? {
        let result = commit_admin(global, op).map_err(|error| match error {
            CliError::Store(StoreOpError::Encode(message)) if message.starts_with("not_found:") => {
                CliError::RouteRefused("not_found/permanent: no live sync candidate".into())
            }
            other => other,
        })?;
        if result["status"] == "resolved" {
            println!("resolved");
        } else if result["cleared"] == true {
            println!("cleared handover_unavailable");
        } else {
            println!("handover_unavailable was not active for this peer");
        }
        return Ok(());
    }
    let report = SyncStatus::read(&store_path(global), &resolve_store_key(global)?)
        .map_err(CliError::Store)?;
    if opts.has_flag("--json") {
        requiredln!(
            "{}",
            serde_json::to_string(&report)
                .map_err(|_| CliError::Io("could not serialize sync status".into()))?
        )?;
    } else {
        print_status(&report)?;
    }
    Ok(())
}

fn print_status(report: &SyncStatus) -> Result<(), CliError> {
    reportln!("sync: {}", report.health)?;
    reportln!(
        "owned items: {}; outgoing notes: {}; duplicates: {}",
        report.owned_items,
        report.outgoing_notes,
        report.duplicates
    )?;
    if report.recovery_pending {
        reportln!("waiting for the startup check")?;
    }
    if let Some(abandon_id) = &report.abandon_id {
        reportln!("abandonment: {abandon_id}")?;
    }
    for row in &report.held_rows {
        reportln!(
            "held {}: waiting for {} ({})",
            row.selector,
            row.fingerprint,
            row.stream_key
        )?;
    }
    for p in &report.peers {
        if p.fingerprint.is_empty() {
            reportln!("local vault:")?;
        } else {
            let binding = match p.bound {
                Some(true) => "bound",
                Some(false) => "unbound",
                None => "binding unknown",
            };
            reportln!(
                "{} ({binding}, box {}, stream {}):",
                p.fingerprint,
                p.box_id.as_deref().unwrap_or("-"),
                p.stream_key
            )?;
            reportln!(
                "  generations: written {} / delivered {} / read {} / applied {}",
                p.last_written.as_deref().unwrap_or("-"),
                p.last_delivered.as_deref().unwrap_or("-"),
                p.last_read.as_deref().unwrap_or("-"),
                p.last_applied.as_deref().unwrap_or("-")
            )?;
            if let Some((items, notes)) = p.retained_items.zip(p.retained_notes) {
                reportln!(
                    "  retained items: {items}; notes: {notes}; duplicates: {}",
                    p.duplicates
                )?;
            }
            if let Some((items, notes)) = p.local_items.zip(p.local_notes) {
                reportln!("  current local items: {items}; notes: {notes}")?;
            }
            if let Some(first) = &p.first_abandon_generation {
                reportln!("  first abandonment generation: {first}")?;
            }
            if let Some(abandon_id) = &p.retained_abandon_id {
                reportln!("  retained abandonment: {abandon_id}")?;
            }
        }
        for (reason, count) in &p.refusal_counts {
            reportln!("  {reason}: {count}")?;
        }
        if !p.conditions.is_empty() {
            reportln!("  conditions: {}", p.conditions.join(", "))?;
        }
    }
    Ok(())
}
