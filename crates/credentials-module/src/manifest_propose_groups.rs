//! `manifest.propose_groups`: one approval card that asks for the action groups the vault
//! has learned since the bots got their permissions.

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
};

use credentials_core::{
    refresh_adapters::github_app::{
        read_installation_permissions, GithubNarrowedInstallationError,
    },
    store::{BotLackingGroups, InstallationPermissions},
};
use tokio::task::JoinSet;

use super::*;
use crate::{access_cingulate::take_back_bot_cards, secret_phone::approval_clock};

pub const OP: &str = "manifest.propose_groups";

/// How long an answer from GitHub about an App's installation is used.
const INSTALLATION_READ_AGE_MS: i64 = 60 * 60 * 1_000;
/// How long the vault waits before it asks again after GitHub couldn't be read.
const INSTALLATION_RETRY_AGE_MS: i64 = 5 * 60 * 1_000;
/// Installations read at the same time.
const PARALLEL_READS: usize = 8;
const READ_TIME_LIMIT: Duration = Duration::from_secs(10);

type Permissions = BTreeMap<String, String>;

/// The last look at each App's installation, so that regular calls don't ask GitHub again.
#[derive(Default)]
pub(crate) struct InstallationReads {
    seen: std::sync::Mutex<HashMap<i64, Reading>>,
    /// Held while reading, so that two calls don't read the same installation.
    reading: tokio::sync::Mutex<()>,
}

struct Reading {
    at_ms: i64,
    /// `None` when GitHub couldn't be read.
    permissions: Option<Permissions>,
}

impl Reading {
    fn is_current(&self, now: i64) -> bool {
        let limit = if self.permissions.is_some() {
            INSTALLATION_READ_AGE_MS
        } else {
            INSTALLATION_RETRY_AGE_MS
        };
        (0..limit).contains(&now.saturating_sub(self.at_ms))
    }
}

impl InstallationReads {
    /// Keep a look at an installation. Every operation that reads one records it here.
    pub(super) fn record(&self, app_id: i64, now: i64, permissions: Option<Permissions>) {
        let reading = Reading {
            at_ms: now,
            permissions,
        };
        self.seen.lock().unwrap().insert(app_id, reading);
    }

    /// The permissions of each bot's installation. An App is missing from the result when
    /// GitHub couldn't be read.
    async fn permissions(
        &self,
        store: &Arc<EncryptedStore>,
        http: Option<Arc<dyn HttpTransport>>,
        bots: &[BotLackingGroups],
        now: i64,
        deadline: Instant,
    ) -> InstallationPermissions {
        let _reading = self.reading.lock().await;
        let stale: Vec<BotLackingGroups> = {
            let mut seen = self.seen.lock().unwrap();
            seen.retain(|_, reading| reading.is_current(now));
            bots.iter()
                .filter(|bot| !seen.contains_key(&bot.app_id))
                .cloned()
                .collect()
        };
        if let Some(http) = http {
            for bots in stale.chunks(PARALLEL_READS) {
                // Keep time to file the card. A later call reads the other bots.
                if Instant::now() + READ_TIME_LIMIT * 2 > deadline {
                    break;
                }
                let mut reads = JoinSet::new();
                for bot in bots {
                    reads.spawn(read(Arc::clone(store), Arc::clone(&http), bot.clone()));
                }
                while let Some(read) = reads.join_next().await {
                    if let Ok(Some((app_id, permissions))) = read {
                        self.record(app_id, now, permissions);
                    }
                }
            }
        }
        let seen = self.seen.lock().unwrap();
        bots.iter()
            .filter_map(|bot| {
                let permissions = seen.get(&bot.app_id)?.permissions.clone()?;
                Some((bot.app_id, permissions))
            })
            .collect()
    }
}

/// Look at one installation. `None` means that GitHub wasn't asked, because the vault has no
/// usable App key.
async fn read(
    store: Arc<EncryptedStore>,
    http: Arc<dyn HttpTransport>,
    bot: BotLackingGroups,
) -> Option<(i64, Option<Permissions>)> {
    let credential = app_credential(&store, &bot.credential_id, &bot.agent_id)
        .await
        .ok()?;
    let reading = read_installation_permissions(&bot.credential_id, &credential, http.as_ref());
    Some((bot.app_id, known_permissions(reading).await))
}

async fn known_permissions(
    reading: impl Future<Output = Result<Permissions, GithubNarrowedInstallationError>>,
) -> Option<Permissions> {
    use GithubNarrowedInstallationError as Error;
    match tokio::time::timeout(READ_TIME_LIMIT, reading).await {
        Ok(Ok(permissions)) => validate_installation_permissions(&permissions)
            .ok()
            .map(|()| permissions),
        // GitHub answered, and the bot can't get any token there.
        Ok(Err(Error::InstallationUnusable | Error::InstallationSuspended)) => {
            Some(Permissions::new())
        }
        Ok(Err(_)) | Err(_) => None,
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn an_installation_read_may_take_10000_ms_and_not_10001() {
    let answer_after = |ms| async move {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        Ok(Permissions::from([("actions".into(), "write".into())]))
    };
    assert!(known_permissions(answer_after(10_000)).await.is_some());
    assert!(known_permissions(answer_after(10_001)).await.is_none());
}

/// Serve one call. A refusal leaves an open card as it is.
pub async fn serve(
    store: &Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
    phone: &Arc<PhoneRequests>,
    machine: Option<&str>,
    (reads, http): (&InstallationReads, Option<Arc<dyn HttpTransport>>),
    principal: Option<&Principal>,
    params: &Value,
) -> ProposeAnswer {
    if !is_plexus(principal) {
        return refusal("not_found", "permanent");
    }
    if !params.as_object().is_some_and(serde_json::Map::is_empty) {
        return ProposeAnswer::InvalidParams;
    }
    match propose(store, outbound, phone, machine, reads, http).await {
        Ok(reply) => ProposeAnswer::Reply(reply),
        Err(error) => store_refusal(error),
    }
}

async fn propose(
    store: &Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
    phone: &Arc<PhoneRequests>,
    machine: Option<&str>,
    reads: &InstallationReads,
    http: Option<Arc<dyn HttpTransport>>,
) -> Result<Value, GhManifestProposalError> {
    let deadline = Instant::now() + PROPOSE_DEADLINE;
    let now = approval_clock()();
    let reader = Arc::clone(store);
    let bots = tokio::task::spawn_blocking(move || reader.bots_lacking_groups(now))
        .await
        .unwrap_or(Err(GhManifestProposalError::StoreError))?;
    let installations = reads.permissions(store, http, &bots, now, deadline).await;

    // The store checks the deadline with the writer held. Do not cancel this job: an
    // admitted transaction must commit and return its reply even after expiry.
    let writer = Arc::clone(store);
    let machine = machine.map(str::to_owned);
    let clock = approval_clock();
    let mut asked = tokio::task::spawn_blocking(move || {
        writer.propose_bot_groups(
            &installations,
            machine.as_deref(),
            || Instant::now() < deadline,
            clock,
        )
    })
    .await
    .unwrap_or(Err(GhManifestProposalError::StoreError))?;

    // Without a connection the next call files the card, and the background pass takes the
    // old one back.
    if let Some(outbound) = outbound {
        match &mut asked.card {
            Some(card) => {
                card.ended_grant_ids.append(&mut asked.ended_grant_ids);
                file_bot_grant_proposal(store, outbound, phone, card, deadline).await?;
            }
            None => {
                take_back_bot_cards(store, outbound, phone, &asked.ended_grant_ids, deadline).await;
            }
        }
    }
    Ok(match asked.card {
        Some(card) => json!({"status":"pending", "card_id":card.card_id, "rows":asked.rows}),
        None => json!({"status":"none", "rows":0}),
    })
}
