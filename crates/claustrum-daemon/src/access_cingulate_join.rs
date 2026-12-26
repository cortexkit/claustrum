//! The one card after a join that asks to keep this computer's permissions.
//!
//! `fleet.adopt` writes down what counted until then. This task waits until the records of
//! the new fleet have arrived, makes the card, sends it and takes it back when it is out of
//! date. The state is in the store, so a restart changes nothing. The feed worker of the
//! parent module reads the answers.

use std::{future::Future, sync::Arc, time::Duration};

use credentials_core::store::fleet_records::{JoinCounts, JoinEvent, JoinStep};
use tokio::time::{sleep, sleep_until, Instant};

use super::{
    agent_cards::takes_sign_in, approval_clock, attach_subject_names, card_filing_reply,
    card_store_call, grant_cards_advertised, read_feed, subject_names_advertised,
    switch_card_advertised, Cingulate, EncryptedStore, GrantFilingReply, OutboundClient,
    PhoneRequests, StoreOpError, CALL_TIMEOUT,
};
use crate::{
    admin_surface::secret_switch_admin::live_heads, wall_deadline::CLOCK_CHECK_INTERVAL,
    ReadSurface,
};
use serde_json::{json, Value};

/// How long to wait after an attempt that another module kept from finishing: Approvals is
/// absent or too old for the card, or Agents and Projects didn't answer.
pub(crate) const RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// A pause after a store write, so that a burst of writes is read once.
const SETTLE: Duration = Duration::from_secs(1);

/// The task, or `None` without a machine id: a permission record could not name this
/// computer.
pub(crate) fn start(
    surface: &Arc<ReadSurface>,
    outbound: OutboundClient,
    phone: Arc<PhoneRequests>,
) -> Option<impl Future<Output = ()> + Send + 'static> {
    surface.fleet_record_guard()?;
    let surface = Arc::clone(surface);
    Some(async move { run(&surface, &outbound, &phone).await })
}

async fn run(surface: &Arc<ReadSurface>, outbound: &OutboundClient, phone: &Arc<PhoneRequests>) {
    let mut writes = surface.subscribe_writes();
    let mut removals = surface.store().grant_revoke_barrier().subscribe();
    let mut retry_at = Instant::now();
    loop {
        // Before the read, so a write during it or during the attempt is not missed.
        writes.borrow_and_update();
        let look_again_at = match look(surface).await {
            Ok(JoinStep::Nothing | JoinStep::AwaitingRecords) => None,
            Ok(JoinStep::At(at_ms)) => {
                let left = at_ms.saturating_sub(approval_clock()()).max(0);
                // The clock is read again after a while, because this timer stands still
                // while the computer sleeps.
                let left = Duration::from_millis(left.unsigned_abs());
                Some(Instant::now() + left.min(CLOCK_CHECK_INTERVAL))
            }
            Ok(JoinStep::Due) if Instant::now() < retry_at => Some(retry_at),
            Ok(JoinStep::Due) => {
                if tend(surface, outbound, phone).await {
                    continue;
                }
                retry_at = Instant::now() + RETRY_INTERVAL;
                Some(retry_at)
            }
            Err(_) => Some(Instant::now() + RETRY_INTERVAL),
        };
        tokio::select! {
            () = async {
                match look_again_at {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {}
            changed = writes.changed() => {
                if changed.is_err() {
                    return;
                }
                sleep(SETTLE).await;
            }
            changed = removals.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// Do what needs the store alone: end what is over or out of date, log each step once, and
/// say what is left to do.
async fn look(surface: &Arc<ReadSurface>) -> Result<JoinStep, StoreOpError> {
    let clock = approval_clock();
    let (step, events) = on_guard(surface, move |surface| {
        let now = clock();
        let store = surface.store();
        if let Some(guard) = surface.fleet_record_guard() {
            guard.end_outdated_join_card(store, now)?;
        }
        match store.fleet_join_step(now)? {
            JoinStep::Due => {
                let events = store.sweep_fleet_join(now)?;
                Ok((store.fleet_join_step(now)?, events))
            }
            step => Ok((step, Vec::new())),
        }
    })
    .await?;
    for event in events {
        log(&event);
    }
    Ok(step)
}

fn log(event: &JoinEvent) {
    match event {
        JoinEvent::Card {
            state,
            counts: JoinCounts { bots, keys },
        } => tracing::info!(
            target: "claustrum",
            code = %state,
            bots,
            keys,
            "the card for the permissions from before the join changed"
        ),
        JoinEvent::ListDeleted {
            counts: JoinCounts { bots, keys },
        } => tracing::info!(
            target: "claustrum",
            bots,
            keys,
            "stopped asking for the permissions from before the join"
        ),
    }
}

/// Take back, make and send the card. Returns whether that left nothing to try again.
pub(crate) async fn tend(
    surface: &Arc<ReadSurface>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
) -> bool {
    let cingulate = Cingulate::new(outbound);
    let store = surface.store();
    // Approvals recognizes a repeated request only while its card is open, and an answer that
    // has already been given counts. So the feed comes first.
    if read_feed(&cingulate, store, phone, &mut Some(0))
        .await
        .is_none()
    {
        return false;
    }
    let mut finished = withdraw(&cingulate, store).await;
    let catalog = cingulate
        .0
        .control_request(&json!({"op":"catalog.list"}), CALL_TIMEOUT)
        .await;
    let Some(catalog) = catalog
        .ok()
        .filter(|catalog| grant_cards_advertised(catalog) && switch_card_advertised(catalog, true))
    else {
        return false;
    };
    let clock = approval_clock();
    let wanted = card_store_call(store, move |store| {
        Ok((
            store.fleet_join_card_unfiled()?,
            store.fleet_join_card_due(clock())?,
        ))
    })
    .await;
    match wanted {
        Ok((false, true)) => {
            // Asked at the same time as the Fonsos, so that the card doesn't wait longer.
            let (heads, sign_in) = tokio::join!(live_heads(outbound, CALL_TIMEOUT), async {
                takes_sign_in(&catalog) && cingulate.apps_show_sign_in().await
            });
            let Some(heads) = heads else {
                return false;
            };
            let clock = approval_clock();
            let made = on_guard(surface, move |surface| {
                let Some(guard) = surface.fleet_record_guard() else {
                    return Ok(false);
                };
                guard.make_join_card(surface.store(), clock(), &heads, sign_in)
            })
            .await;
            match made {
                Ok(true) => {}
                Ok(false) | Err(_) => return false,
            }
        }
        Ok((true, _)) => {}
        Ok((false, false)) => return finished,
        Err(_) => return false,
    }
    finished &= file(&cingulate, store, subject_names_advertised(&catalog)).await;
    // Its answer comes through the feed, and the cards it replaced are taken back there.
    phone.wake().notify_one();
    finished
}

async fn file(cingulate: &Cingulate<'_>, store: &Arc<EncryptedStore>, names: bool) -> bool {
    let clock = approval_clock();
    let claimed = card_store_call(store, move |store| {
        store.claim_fleet_join_card(clock(), true)
    })
    .await;
    let Ok(Some(attempt)) = claimed else {
        return claimed.is_ok();
    };
    let reply = send(cingulate, store, attempt.body, names).await;
    record(store, attempt.card_key, reply).await
}

async fn send(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    mut body: Value,
    names: bool,
) -> GrantFilingReply {
    if names {
        attach_subject_names(store, &mut body).await;
    }
    card_filing_reply(cingulate.call_raw("consent.request", body).await)
}

/// Returns whether Approvals gave an answer that the vault could keep.
async fn record(store: &Arc<EncryptedStore>, card_key: String, reply: GrantFilingReply) -> bool {
    let known = !matches!(reply, GrantFilingReply::Unknown);
    let clock = approval_clock();
    let recorded = card_store_call(store, move |store| {
        store.record_fleet_join_card(&card_key, reply.outcome(), clock())
    })
    .await;
    known && recorded.is_ok()
}

/// Take back the cards that the vault has ended. For one whose filing reply was lost, the
/// same request brings its id.
async fn withdraw(cingulate: &Cingulate<'_>, store: &Arc<EncryptedStore>) -> bool {
    let clock = approval_clock();
    let Ok(cards) =
        card_store_call(store, move |store| store.fleet_join_withdrawals(clock())).await
    else {
        return false;
    };
    let mut finished = true;
    for card in cards {
        let card_id = match card.card_id {
            Some(card_id) => card_id,
            None => match send(cingulate, store, card.body, false).await {
                GrantFilingReply::Filed(card_id) => card_id,
                reply => {
                    finished &= record(store, card.card_key, reply).await;
                    continue;
                }
            },
        };
        if !cingulate.withdraw(&card_id).await {
            finished = false;
            continue;
        }
        let card_key = card.card_key;
        finished &= card_store_call(store, move |store| {
            store.confirm_fleet_join_withdrawal(&card_key)
        })
        .await
        .is_ok();
    }
    finished
}

async fn on_guard<T: Send + 'static>(
    surface: &Arc<ReadSurface>,
    work: impl FnOnce(&ReadSurface) -> Result<T, StoreOpError> + Send + 'static,
) -> Result<T, StoreOpError> {
    let surface = Arc::clone(surface);
    tokio::task::spawn_blocking(move || work(&surface))
        .await
        .unwrap_or_else(|_| Err(StoreOpError::Store("store task failed".into())))
}
