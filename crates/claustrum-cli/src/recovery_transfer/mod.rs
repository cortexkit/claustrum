//! Watch an online recovery import through filing, without owning the transfer.

mod clock;
mod reply;
pub(crate) mod status_view;
mod words;

use super::{
    admin_client::{self, RouteCommit, APPROVAL_RPC_MAX_WAIT},
    asked_too_soon, custody_for, resolve_data_dir, resolve_subc_connection, resolver,
    tokio_block_on, CliError, MasterKey, ParsedOptions, ResolverConfig,
};
use crate::cli_support::report::requiredln;
use claustrum_outbound::outbound::ADMIN_OP_BUDGET;
use clock::{FilingClock, Sample};
use credentials_core::{
    admin_ops::{
        AdminOpBody, RecoveryTransferStartArgs, RecoveryTransferStatusArgs, ADMIN_OP_SCHEMA_V2,
    },
    recovery_transfer::{offer_display_ids, Endpoint, RefusalClass::*},
};
use reply::{
    Attempt, AttemptStatus, Failure, LocalCode::*, Offer, OffersReason, Phase, Start, Summary,
    Timing,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::{
    cell::{Cell, OnceCell},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};
use tokio::{sync::oneshot, time};

// THRESHOLD: An outstanding transfer start gets one timing read per second.
const MIN_STATUS_INTERVAL: Duration = Duration::from_secs(1);
// THRESHOLD: A command watches for a filing receipt for at most ten seconds after handoff.
const FILING_LIMIT: Duration = Duration::from_secs(10);

type Outcome = Result<Success, (Failure, Option<String>)>;

enum Success {
    AlreadyKept(String),
    Receipt(Box<Attempt>),
}

pub(super) fn run(globals: &ParsedOptions, options: &ParsedOptions) -> Result<(), CliError> {
    let expected = options
        .optional("--expect-id")
        .map(|id| id.to_ascii_lowercase());
    let outcome = if expected.as_deref().is_some_and(|id| !reply::valid_id(id)) {
        Err((Failure::new(InvalidParams, Permanent), None))
    } else {
        let route = Route::resolve(globals).map_err(|failure| (failure, None));
        route.and_then(|route| {
            tokio_block_on(transfer(
                &route,
                expected.as_deref(),
                options.has_flag("--replace"),
            ))
        })
    };
    render(outcome, options.has_flag("--json"), globals)
}

trait Rpc {
    async fn call(&self, op: AdminOpBody, on_send: Option<&dyn Fn()>) -> RouteCommit;
}

struct Route {
    config: ResolverConfig,
    custody: resolver::Custody,
    connection: PathBuf,
    key: OnceCell<MasterKey>,
}

impl Route {
    fn resolve(globals: &ParsedOptions) -> Result<Self, Failure> {
        let (data_dir, explicit) = resolve_data_dir(globals).map_err(local_failure)?;
        let connection =
            resolve_subc_connection(globals, explicit).ok_or_else(Failure::not_running)?;
        let key_path = globals.optional("--key-path").map(PathBuf::from);
        let custody = custody_for(&data_dir);
        let source = custody
            .select_source(key_path.as_deref())
            .map_err(local_failure)?;
        Ok(Self {
            config: ResolverConfig { data_dir, source },
            custody,
            connection,
            key: OnceCell::new(),
        })
    }
}

impl Rpc for Route {
    async fn call(&self, op: AdminOpBody, on_send: Option<&dyn Fn()>) -> RouteCommit {
        let mut resolved = None;
        let result = admin_client::transfer_call(
            &self.config,
            &self.custody,
            &self.connection,
            &op,
            self.key.get(),
            &mut resolved,
            on_send,
        )
        .await;
        if let Some(key) = resolved {
            let _ = self.key.set(key);
        }
        result
    }
}

fn status(request_id: Option<String>, start_id: Option<String>) -> AdminOpBody {
    AdminOpBody::RecoveryTransferStatus(RecoveryTransferStatusArgs {
        v: ADMIN_OP_SCHEMA_V2,
        request_id,
        start_id,
    })
}

fn local_failure(_: impl std::fmt::Display) -> Failure {
    Failure::new(StoreError, Transient)
}

fn initial_refusal(route: RouteCommit) -> Failure {
    match route {
        RouteCommit::Refused(text) => Failure::admin_frame(text),
        RouteCommit::LocalFailure(text) => local_failure(text),
        RouteCommit::VaultClosed(_) => Failure::new(VaultLocked, Transient),
        RouteCommit::Committed(value) => reply::decode_refusal(value)
            .map(|(failure, _)| failure)
            .unwrap_or_else(|| Failure::new(RecoveryOffersUnknown, Transient)),
        _ => Failure::not_running(),
    }
}

struct Selection {
    boot: String,
    offers: Vec<Offer>,
}

fn choose(summary: Summary, expect: Option<&str>) -> Result<Selection, Failure> {
    let Summary {
        boot_id,
        mut offers,
        offers_reason,
        conflict,
        transfer,
    } = summary;
    if !reply::valid_id(&boot_id) || offers.iter().any(|offer| !offer.valid()) {
        return Err(Failure::new(RecoveryOffersUnknown, Transient));
    }
    let selected_key = expect.or_else(|| {
        (!conflict)
            .then(|| offers.first().map(|offer| offer.recovery_key_id.as_str()))
            .flatten()
    });
    if let Some(attempt) = transfer.filter(|attempt| {
        attempt.valid()
            && attempt.live()
            && selected_key.map_or(!conflict, |id| id == attempt.recovery_key_id)
    }) {
        return Ok(Selection {
            boot: boot_id,
            offers: vec![Offer {
                sender: attempt.sender,
                receiver: attempt.receiver,
                recovery_key_id: attempt.recovery_key_id,
            }],
        });
    }
    if offers.is_empty() {
        return Err(match offers_reason.unwrap_or(OffersReason::Unknown) {
            OffersReason::NoComputer | OffersReason::NoKey => {
                Failure::new(RecoveryNoOffer, Permanent)
            }
            OffersReason::Unusable => Failure::new(RecoveryOfferUnusable, Permanent),
            OffersReason::ComputerRemoved => Failure::new(TransferComputerRemoved, Permanent),
            OffersReason::Unknown => Failure::new(RecoveryOffersUnknown, Transient),
        });
    }
    if conflict && expect.is_none() {
        return Err(Failure::new(RecoverySelectionRequired, Permanent));
    }
    if let Some(id) = selected_key.map(str::to_owned) {
        offers.retain(|offer| offer.recovery_key_id == id);
    }
    if offers.is_empty() {
        return Err(Failure::new(RecoveryKeyNotOffered, Permanent));
    }
    Ok(Selection {
        boot: boot_id,
        offers,
    })
}

async fn transfer(rpc: &impl Rpc, expect: Option<&str>, replace: bool) -> Outcome {
    let initial = rpc.call(status(None, None), None).await;
    let summary = match initial {
        RouteCommit::Committed(value) if value.get("error").is_none() => {
            serde_json::from_value(value)
                .map_err(|_| (Failure::new(RecoveryOffersUnknown, Transient), None))?
        }
        other => return Err((initial_refusal(other), None)),
    };
    let Selection { boot, offers } = choose(summary, expect).map_err(|failure| (failure, None))?;
    let walk = Sample::now();
    let mut best: Option<Failure> = None;
    for (index, offer) in offers.iter().enumerate() {
        if index != 0
            && walk
                .short_remaining(Sample::now(), ADMIN_OP_BUDGET)
                .is_none()
        {
            break;
        }
        let computer = other_computer(&offer.sender, &offer.receiver);
        eprintln!("Checking {computer} for the recovery key.");
        let outcome = start(rpc, &boot, offer, replace)
            .await
            .map_err(|(mut failure, id)| {
                failure.other_computer = Some(computer.clone());
                (failure, id)
            })?;
        match outcome {
            (Start::AlreadyKept(id), _) => return Ok(Success::AlreadyKept(id)),
            (Start::Started(attempt), filing) => {
                return wait_for_receipt(rpc, &boot, attempt, filing).await
            }
            (Start::Refused(mut failure, can_walk), _) => {
                failure.other_computer = Some(computer);
                if !can_walk {
                    return Err((failure, None));
                }
                if best
                    .as_ref()
                    .is_none_or(|old| failure.walk_priority() < old.walk_priority())
                {
                    best = Some(failure);
                }
            }
        }
    }
    Err((best.unwrap_or_else(Failure::unconfirmed), None))
}

fn start_id() -> Result<String, Failure> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Failure::new(StoreError, Transient))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn decode_start(result: RouteCommit, offer: &Offer, sent: bool) -> Result<Start, Failure> {
    Ok(match result {
        RouteCommit::Committed(value) => {
            Start::decode(value, offer).ok_or_else(Failure::unconfirmed)?
        }
        RouteCommit::Refused(text) => Start::Refused(Failure::admin_frame(text), false),
        other => {
            return Err(if sent {
                Failure::unconfirmed()
            } else {
                initial_refusal(other)
            })
        }
    })
}

enum StartEvent {
    Reply(RouteCommit),
    Timing(Sample, Option<Timing>),
    Lost,
}

async fn start(
    rpc: &impl Rpc,
    boot: &str,
    offer: &Offer,
    replace: bool,
) -> Result<(Start, FilingClock), (Failure, Option<String>)> {
    let start_id = start_id().map_err(|failure| (failure, None))?;
    let op = AdminOpBody::RecoveryTransferStart(RecoveryTransferStartArgs {
        v: ADMIN_OP_SCHEMA_V2,
        from: offer.sender.computer.clone(),
        expect_id: offer.recovery_key_id.clone(),
        replace,
        start_id: start_id.clone(),
    });
    let (notify, mut sending) = oneshot::channel();
    let notify = Cell::new(Some(notify));
    let on_send = || {
        if let Some(notify) = notify.take() {
            let _ = notify.send(Sample::now());
        }
    };
    let reply = rpc.call(op, Some(&on_send));
    tokio::pin!(reply);
    let mut lost_route = false;
    let sent = tokio::select! {
        biased;
        stamp = &mut sending => stamp,
        result = &mut reply => {
            let sent = notify.take().is_none();
            if sent && matches!(result, RouteCommit::Indeterminate(_)) {
                // The send and the lost reply can happen in the same poll. Use the send's
                // timestamp and check the same start ID, without polling the finished RPC.
                lost_route = true;
                sending.await
            } else {
                return decode_start(result, offer, sent)
                    .map(|start| (start, FilingClock::new(Sample::now(), Duration::ZERO)))
                    .map_err(|failure| (failure, None));
            }
        }
    }
    .map_err(|_| (Failure::unconfirmed(), None))?;
    let long_end = sent.elapsed + APPROVAL_RPC_MAX_WAIT;
    let mut next_read = sent.elapsed + MIN_STATUS_INTERVAL;
    let mut filing: Option<FilingClock> = None;
    let mut question = None;
    loop {
        let next_event = async {
            let timing = async {
                time::sleep_until(next_read).await;
                let at = Sample::now();
                let result = rpc.call(status(None, Some(start_id.clone())), None).await;
                let timing = match result {
                    RouteCommit::Committed(value) => serde_json::from_value::<Timing>(value).ok(),
                    _ => None,
                }
                .filter(|timing| timing.boot_id == boot);
                StartEvent::Timing(at, timing)
            };
            tokio::pin!(timing);
            loop {
                tokio::select! {
                    result = &mut reply, if !lost_route => match result {
                        RouteCommit::Indeterminate(_) => {
                            lost_route = true;
                            if question == Some(false) {
                                return StartEvent::Lost;
                            }
                        }
                        result => return StartEvent::Reply(result),
                    },
                    result = &mut timing => return result,
                }
            }
        };
        let within_long_wait = async { time::timeout_at(long_end, next_event).await.ok() };
        let event = match filing {
            Some(clock) => clock.run(within_long_wait).await.flatten(),
            None => within_long_wait.await,
        };
        let now = Sample::now();
        match event.filter(|_| now.elapsed < long_end) {
            Some(StartEvent::Reply(result)) => {
                return decode_start(result, offer, true)
                    .map(|start| {
                        (
                            start,
                            filing.unwrap_or_else(|| FilingClock::new(now, Duration::ZERO)),
                        )
                    })
                    .map_err(|failure| (failure, None));
            }
            Some(StartEvent::Timing(at, timing)) => {
                next_read = at.elapsed + MIN_STATUS_INTERVAL;
                // An older call's handoff is not a measurement of this send.
                let timing = timing.filter(|timing| {
                    timing
                        .handoff_age_ms
                        .is_none_or(|age| Duration::from_millis(age) <= sent.age(now))
                });
                if let Some(timing) = &timing {
                    question = Some(timing.question);
                } else if lost_route {
                    break;
                }
                if let Some(age) = timing.and_then(|timing| timing.handoff_age_ms) {
                    let clock = filing
                        .get_or_insert_with(|| FilingClock::new(at, Duration::from_millis(age)));
                    if clock.remaining(now).is_none() {
                        break;
                    }
                }
                if lost_route && question == Some(false) {
                    break;
                }
            }
            Some(StartEvent::Lost) | None => break,
        }
    }
    Err((Failure::unconfirmed(), None))
}

async fn wait_for_receipt(
    rpc: &impl Rpc,
    boot: &str,
    started: Box<Attempt>,
    clock: FilingClock,
) -> Outcome {
    fn terminal(attempt: &Attempt) -> bool {
        !matches!(attempt.state, Phase::Requesting) || attempt.reason.is_some()
    }
    fn outcome(attempt: Box<Attempt>) -> Outcome {
        if let Some(mut failure) = Failure::from_attempt(&attempt) {
            failure.other_computer = Some(other_computer(&attempt.sender, &attempt.receiver));
            return Err((failure, Some(attempt.request_id)));
        }
        Ok(Success::Receipt(attempt))
    }
    if terminal(&started) {
        return outcome(started);
    }
    let result = clock
        .run(async {
            loop {
                if let RouteCommit::Committed(value) = rpc
                    .call(status(Some(started.request_id.clone()), None), None)
                    .await
                {
                    if let Ok(read) = serde_json::from_value::<AttemptStatus>(value) {
                        if read.boot_id == boot
                            && read.transfer.valid()
                            && read.transfer.matches_start(&started)
                            && terminal(&read.transfer)
                        {
                            return outcome(Box::new(read.transfer));
                        }
                    }
                }
                time::sleep(MIN_STATUS_INTERVAL).await;
            }
        })
        .await;
    result.unwrap_or_else(|| Err((Failure::unconfirmed(), Some(started.request_id))))
}

fn failure_json(failure: &Failure, request_id: Option<&str>) -> Value {
    let mut value = json!({"error": failure});
    if let Some(id) = request_id {
        value["request_id"] = json!(id);
    }
    if let Some(retry_at_ms) = failure.retry_at_ms {
        value["retry_at_ms"] = json!(retry_at_ms);
    }
    value
}

/// The sentence for a program that shows it to a person. The terminal names the code after it.
fn without_code<'a>(refusal: &'a str, code: &str) -> &'a str {
    refusal
        .strip_suffix(&format!(" ({code})"))
        .unwrap_or(refusal)
}

fn success_receipt(attempt: &Attempt) -> (&'static str, &str, &str) {
    let state = match attempt.state {
        Phase::Waiting => "waiting",
        Phase::Approved => "approved",
        Phase::Committing => "committing",
        Phase::Imported => "stored",
        _ => unreachable!("only a filed or completed attempt is a success"),
    };
    let (from, to) = offer_display_ids(&attempt.sender.computer, &attempt.receiver.computer)
        .expect("the reply checked both computer IDs");
    (state, from, to)
}

fn receipt_json(attempt: &Attempt) -> Value {
    let (state, from, to) = success_receipt(attempt);
    json!({
        "request_id": attempt.request_id, "state": state, "expires_at_ms": attempt.expires_at_ms,
        "from": { "name": attempt.sender.name, "suffix": from },
        "to": { "name": attempt.receiver.name, "suffix": to },
    })
}

fn kept_json(recovery_key_id: &str) -> Value {
    json!({"state": "already_kept", "recovery_key_id": recovery_key_id})
}

fn other_computer(sender: &Endpoint, receiver: &Endpoint) -> String {
    words::other_computer(sender, receiver).expect("the reply checked both computer IDs")
}

fn receipt_words(attempt: &Attempt, state: &str, from: &str, to: &str) -> String {
    let words = match state {
        "waiting" => "Waiting for approval",
        "approved" => "Approved; the key is not yet kept",
        "committing" => "Keeping the recovery key",
        _ => "Recovery key stored",
    };
    let from = words::display_computer(&attempt.sender.name, from);
    let to = words::display_computer(&attempt.receiver.name, to);
    format!("{words}: {from} to {to}.")
}

fn render(outcome: Outcome, json_output: bool, globals: &ParsedOptions) -> Result<(), CliError> {
    match outcome {
        Ok(Success::AlreadyKept(recovery_key_id)) => {
            if json_output {
                requiredln!("{}", kept_json(&recovery_key_id))?;
            } else {
                requiredln!("Recovery key {recovery_key_id} was already kept on this computer.")?;
            }
        }
        Ok(Success::Receipt(attempt)) => {
            let (state, from, to) = success_receipt(&attempt);
            let answer = words::answer_line(&attempt);
            if json_output {
                requiredln!("{}", receipt_json(&attempt))?;
                if let Some(line) = answer {
                    eprintln!("{line}");
                }
            } else {
                requiredln!("{}", receipt_words(&attempt, state, from, to))?;
                if let Some(line) = answer {
                    requiredln!("{line}")?;
                }
            }
        }
        Err((failure, request_id)) => {
            let retry = failure.retry_at_ms.and_then(words::deadline);
            let advice = if failure.code() == "vault_locked" {
                resolve_data_dir(globals).ok().map(|(dir, _)| {
                    format!(
                        "{} (vault_locked)",
                        admin_client::closed_vault_sentence(&dir)
                    )
                })
            } else {
                failure
                    .asked_too_soon
                    .map(|wait| format!("{} ({})", asked_too_soon(wait), failure.code()))
            };
            let refusal = advice.unwrap_or_else(|| {
                words::refusal(
                    failure.code(),
                    failure.other_computer.as_deref(),
                    retry.as_deref(),
                )
            });
            if json_output {
                let mut reply = failure_json(&failure, request_id.as_deref());
                reply["error"]["message"] = json!(without_code(&refusal, failure.code()));
                requiredln!("{reply}")?;
            }
            eprintln!("{refusal}");
            if words::offers_other_import(failure.code()) {
                eprintln!("You can also import from recovery words or a recovery file.");
            }
            return Err(CliError::Reported(ExitCode::from(failure.exit())));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
