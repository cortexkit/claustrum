//! Goes on looking whether a person has installed a GitHub App that this vault created.
//!
//! The command that creates an App waits only a few minutes for the installation, and only
//! while its window is open. Until the installation is known, the App stays hidden from
//! programs and Agents and Projects doesn't know it as the Fonso's bot. The rows of the
//! waiting Apps and their creation times are the whole schedule. Whether Agents and Projects
//! took the identity of an installed App isn't in them, so each start asks there once. A
//! restart therefore loses nothing.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use credentials_core::{
    engine::RefreshEngine,
    refresh_adapters::{
        github_app::{check_github_app, GithubAppCheck},
        RefreshError,
    },
    store::{StoreOpError, WaitingGitHubApp},
};
use tokio::time::{sleep_until, timeout_at, Instant};

use super::{app_store_task, has_no_identity, record_app_identity, ForFonso, GitHubAppAdmin};
use crate::{
    admin_surface::AdminSurface,
    federation::{OutboundClient, ADMIN_OP_BUDGET},
};

/// The audit actor for a change that the vault makes by itself.
const VAULT_ACTOR: &str = "vault";

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Up to this age an App is looked at every minute: most people install at once.
pub(super) const EVERY_MINUTE_LIMIT: Duration = HOUR;
/// Up to this age an App is looked at every ten minutes.
pub(super) const TEN_MINUTES_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);
/// From this age on, only a start of the vault or the command looks at it.
pub(super) const HOURLY_LIMIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// How long to wait before the next look at an App of this age.
pub(super) fn pause(age: Duration) -> Option<Duration> {
    if age < EVERY_MINUTE_LIMIT {
        Some(MINUTE)
    } else if age < TEN_MINUTES_LIMIT {
        Some(10 * MINUTE)
    } else if age < HOURLY_LIMIT {
        Some(HOUR)
    } else {
        None
    }
}

#[derive(Default)]
pub(super) struct InstallWatch {
    due: HashMap<WaitingGitHubApp, Instant>,
    /// Installed Apps whose Fonso's identity Agents and Projects could not take yet.
    unrecorded: HashSet<WaitingGitHubApp>,
    /// Apps that were installed already at the start, until their Fonso is known to have an
    /// identity. A vault that stopped before it could record one left no trace of that. Agents
    /// and Projects is asked again before each try, because a person may have chosen another
    /// identity meanwhile.
    unconfirmed: HashSet<WaitingGitHubApp>,
    started: bool,
}

enum Look {
    /// Nothing is left to do for this App.
    Done,
    NotInstalled,
    /// GitHub gave no answer, the store couldn't be read, or another operation is using the App.
    Unknown,
    Unrecorded,
}

impl AdminSurface {
    /// Look for the installation of the Apps that wait for one, until the daemon stops.
    pub(crate) async fn watch_app_installations(self: Arc<Self>) {
        let mut watch = InstallWatch::default();
        loop {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let next = self
                .github_apps
                .look_for_installations(
                    &self.engine,
                    self.home.outbound(),
                    &mut watch,
                    Instant::now(),
                    now_ms,
                )
                .await;
            let due = async {
                match next {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = due => {}
                () = self.github_apps.agent_app_writes.changed() => {}
            }
        }
    }
}

/// Whether an installed App's Fonso has no GitHub identity yet. `None` when Agents and
/// Projects gave no answer.
async fn identity_missing(
    outbound: Option<&OutboundClient>,
    app: &WaitingGitHubApp,
) -> Option<bool> {
    let deadline = Instant::now() + ADMIN_OP_BUDGET;
    let read = has_no_identity(outbound?, &app.agent, deadline);
    match timeout_at(deadline, read).await {
        Ok(Ok(missing)) => Some(missing),
        // The Fonso is gone, or the vault may not ask. Waiting changes neither.
        Ok(Err("gone" | "caller_forbidden")) => Some(false),
        Ok(Err(_)) | Err(_) => None,
    }
}

impl GitHubAppAdmin {
    /// Look at every App that is due and say when the next one is. `None` means that no App
    /// waits, so there is nothing to do until an App is created or arrives with its Fonso.
    pub(super) async fn look_for_installations(
        &self,
        engine: &RefreshEngine,
        outbound: Option<&OutboundClient>,
        watch: &mut InstallWatch,
        now: Instant,
        now_ms: i64,
    ) -> Option<Instant> {
        let store = Arc::clone(engine.store());
        // Without Agents and Projects there is nobody to ask.
        let ask_for_installed = !watch.started && outbound.is_some();
        let listed = tokio::task::spawn_blocking(move || {
            let installed = if ask_for_installed {
                store.github_apps_installed()?
            } else {
                Vec::new()
            };
            Ok::<_, StoreOpError>((store.github_apps_waiting_for_install()?, installed))
        });
        let Ok(Ok((waiting, installed))) = listed.await else {
            return Some(now + 10 * MINUTE);
        };
        let first = !std::mem::replace(&mut watch.started, true);
        watch.unconfirmed.extend(installed);
        let apps: HashSet<_> = waiting
            .into_iter()
            .chain(watch.unrecorded.iter().cloned())
            .chain(watch.unconfirmed.iter().cloned())
            .collect();
        let mut next = HashMap::new();
        for app in apps {
            let age = Duration::from_millis(
                u64::try_from(now_ms.saturating_sub(app.created_at_ms)).unwrap_or(0),
            );
            let due = match watch.due.get(&app) {
                Some(due) => Some(*due),
                None if first => Some(now),
                None => pause(age).map(|pause| now + pause),
            };
            let Some(due) = due else { continue };
            if due > now {
                next.insert(app, due);
                continue;
            }
            let only_if_missing = watch.unconfirmed.contains(&app);
            if only_if_missing {
                match identity_missing(outbound, &app).await {
                    Some(true) => {}
                    Some(false) => {
                        watch.unconfirmed.remove(&app);
                        continue;
                    }
                    None => {
                        next.insert(app, now + pause(age).unwrap_or(HOUR));
                        continue;
                    }
                }
            }
            let again = match self.look(engine, outbound, &app, only_if_missing).await {
                Look::Done => {
                    watch.unrecorded.remove(&app);
                    watch.unconfirmed.remove(&app);
                    None
                }
                Look::NotInstalled => pause(age),
                // An old App gets one look at each start. A look without an answer
                // doesn't count, for example while the network isn't up yet.
                Look::Unknown => Some(pause(age).unwrap_or(HOUR)),
                Look::Unrecorded => {
                    if !only_if_missing {
                        watch.unrecorded.insert(app.clone());
                    }
                    Some(pause(age).unwrap_or(HOUR))
                }
            };
            if let Some(again) = again {
                next.insert(app, now + again);
            }
        }
        watch.due = next;
        watch.due.values().min().copied()
    }

    async fn look(
        &self,
        engine: &RefreshEngine,
        outbound: Option<&OutboundClient>,
        app: &WaitingGitHubApp,
        only_if_missing: bool,
    ) -> Look {
        let Ok(deadline) = self.admit(engine).await else {
            return Look::Unknown;
        };
        let store = Arc::clone(engine.store());
        let (id, agent) = (app.id.clone(), app.agent.clone());
        let read =
            tokio::task::spawn_blocking(move || store.github_app_install_material(&id, &agent));
        let material = match read.await {
            Ok(Ok(material)) => material,
            // A failed read says nothing about the App. All the others mean that it is gone,
            // belongs to another Fonso now, or can't be used.
            Ok(Err(StoreOpError::Store(_) | StoreOpError::DatabaseDamaged(_))) | Err(_) => {
                return Look::Unknown
            }
            Ok(Err(_)) => return Look::Done,
        };
        let Ok(http) = self.http() else {
            return Look::Unknown;
        };
        let check = check_github_app(&material.id, &material.oauth, http.as_ref());
        let installation_id = match timeout_at(deadline, check).await {
            Ok(Ok(GithubAppCheck::Ok {
                installation_id, ..
            })) if installation_id > 0 => Some(installation_id),
            // It is installed, but the vault can't choose between the accounts.
            Ok(Ok(GithubAppCheck::SeveralInstallations(_))) => None,
            Err(_) | Ok(Err(RefreshError::Transport(_) | RefreshError::Status(429 | 500.., _))) => {
                return Look::Unknown
            }
            Ok(_) => return Look::NotInstalled,
        };
        // GitHub was asked without the App's lock, and this never waits for it: whoever has
        // it, such as the command that creates the App, goes first.
        let Some(lock) = engine.try_admin_lock(&app.id) else {
            return Look::Unknown;
        };
        let agent = app.agent.clone();
        // This refuses if the App changed since it was read, and an App that somebody
        // else published meanwhile stays as it is, without a second audit row.
        let published = app_store_task(engine, lock, move |store| {
            store.publish_github_app_installation(&material, &agent, VAULT_ACTOR)?;
            Ok::<_, StoreOpError>(material)
        })
        .await;
        // Hold the lock until the identity is written, so that a removal of the App can't
        // clear the identity just before this writes it.
        let Ok((_lock, Ok(material))) = published else {
            return Look::Unknown;
        };
        let Some(installation_id) = installation_id else {
            return Look::Done;
        };
        let record = record_app_identity(
            http.as_ref(),
            outbound,
            engine.store(),
            &material,
            ForFonso {
                agent: &app.agent,
                only_if_missing,
            },
            installation_id,
            deadline,
        );
        match timeout_at(deadline, record)
            .await
            .unwrap_or(Err("identity_unavailable"))
        {
            Ok(()) => Look::Done,
            // These can pass by themselves. The others need a person, who sees the reason
            // when running the command again.
            Err(
                "identity_unavailable"
                | "bot_user_unavailable"
                | "agent_residence_unknown"
                | "invalid_state",
            ) => Look::Unrecorded,
            Err(_) => Look::Done,
        }
    }
}
