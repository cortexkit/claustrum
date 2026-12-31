use std::{sync::Mutex, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery::{derive_engram_key, recovery_key_id, RecoveryKey, RestoreKeyAudit, RestoreKeyUse},
    secret::Secret,
};
use serde::Serialize;
use tokio::{sync::watch, time::Instant};

use crate::managed_restore::{EarlierKey, Steps};

use super::{Backup, EntryAnswer, Fetch, Refusal, RunStatus, TRY_TIME};

pub(super) const PREVIEW_TIME: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
pub(crate) struct State {
    slot: Mutex<Slot>,
    pub(super) handoff: tokio::sync::Mutex<()>,
    steps: Steps,
}

#[derive(Default)]
struct Slot {
    revision: u64,
    closed: bool,
    entry: Option<Entry>,
}

struct Entry {
    _retained: watch::Sender<()>,
    source: (u16, u32),
    data: Option<Key>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) run: String,
    pub(super) backup: Backup,
}

struct Key {
    key: RecoveryKey,
    earlier: Option<(String, EarlierKey)>,
    account: String,
    preview_end: Instant,
    forget_at_ms: i64,
    /// When a stopped run's key is forgotten, unless the run goes on before.
    stopped_end: Option<Instant>,
    phase: Phase,
}

enum Phase {
    Candidate {
        id: String,
        end: Instant,
        used: bool,
    },
    Accepted {
        picked: Option<Backup>,
        binding: Option<Binding>,
    },
}

pub(super) struct Ticket {
    pub(super) revision: u64,
    pub(super) cancelled: watch::Receiver<()>,
}

pub(super) struct Snapshot {
    pub(super) revision: u64,
    pub(super) binding: Option<Binding>,
    pub(super) preview_end: Instant,
}

#[derive(Serialize)]
pub(super) struct Release<'a> {
    key_b64url: Secret<String>,
    recovery_key_id: String,
    account_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    forget_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup: Option<&'a Backup>,
}

impl Slot {
    fn key(&mut self, account: Option<&str>) -> Result<&mut Key, Refusal> {
        if self
            .entry
            .as_ref()
            .and_then(|entry| entry.data.as_ref())
            .is_some_and(|key| account != Some(key.account.as_str()) || key.expired())
        {
            self.entry = None;
        }
        self.entry
            .as_mut()
            .and_then(|entry| entry.data.as_mut())
            .ok_or(Refusal::NeedsKey)
    }
}

impl Key {
    fn expired(&self) -> bool {
        match &self.phase {
            Phase::Candidate { end, .. } => Instant::now() >= *end,
            Phase::Accepted { binding, .. } => {
                let end = match binding {
                    None => Some(self.preview_end),
                    Some(_) => self.stopped_end,
                };
                end.is_some_and(|end| Instant::now() >= end)
            }
        }
    }

    fn snapshot(&self, revision: u64) -> Snapshot {
        Snapshot {
            revision,
            binding: match &self.phase {
                Phase::Candidate { .. } => None,
                Phase::Accepted { binding, .. } => binding.clone(),
            },
            preview_end: self.preview_end,
        }
    }

    fn admit_fetch(
        &self,
        request: &Fetch,
        active: Option<&Binding>,
    ) -> Result<RestoreKeyUse, Refusal> {
        match (&self.phase, request) {
            (
                Phase::Candidate {
                    id, used: false, ..
                },
                Fetch::Try(candidate),
            ) if id == candidate => Ok(RestoreKeyUse::Try),
            (Phase::Candidate { .. }, _) | (_, Fetch::Try(_)) => Err(Refusal::NeedsKey),
            (
                Phase::Accepted {
                    binding: Some(_), ..
                },
                Fetch::List | Fetch::Backup(_),
            ) => Err(Refusal::PlanChanged),
            (Phase::Accepted { .. }, Fetch::List) => Ok(RestoreKeyUse::List),
            (Phase::Accepted { .. }, Fetch::Backup(_)) => Ok(RestoreKeyUse::Backup),
            (Phase::Accepted { picked, binding }, Fetch::Run(run)) => {
                let active = active.ok_or(Refusal::RunNotActive)?;
                if active.run != *run
                    || binding.as_ref().is_some_and(|bound| bound != active)
                    || picked.as_ref().is_some_and(|pick| pick != &active.backup)
                {
                    return Err(Refusal::PlanChanged);
                }
                Ok(RestoreKeyUse::Run)
            }
        }
    }
}

impl State {
    fn lock(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn close(&self) {
        let mut slot = self.lock();
        slot.closed = true;
        slot.entry = None;
    }

    pub(super) fn is_closed(&self) -> bool {
        self.lock().closed
    }

    pub(crate) fn steps(&self) -> &Steps {
        &self.steps
    }

    /// The entered key for the vault's own step of a running restore. Like a release to
    /// Backup and Restore, it binds the key to this run and its backup.
    pub(super) fn key_for_step(
        &self,
        account: &str,
        active: &Binding,
        plan: &str,
    ) -> Result<(RecoveryKey, Option<EarlierKey>), Refusal> {
        let mut slot = self.lock();
        let key = slot.key(Some(account))?;
        key.admit_fetch(&Fetch::Run(active.run.clone()), Some(active))?;
        if let Phase::Accepted { binding, .. } = &mut key.phase {
            *binding = Some(active.clone());
        }
        key.stopped_end = None;
        let earlier = key
            .earlier
            .as_ref()
            .and_then(|(digest, earlier)| (digest == plan).then(|| earlier.for_step()));
        Ok((RecoveryKey::new(*key.key.expose()), earlier))
    }

    pub(super) fn accept_earlier(
        &self,
        snapshot: &Snapshot,
        account: Option<&str>,
        plan: String,
        needs_key_id: Option<&str>,
        words: Secret<String>,
    ) -> EntryAnswer {
        let mut slot = self.lock();
        if slot.revision != snapshot.revision {
            return EntryAnswer::unavailable();
        }
        let Ok(key) = slot.key(account) else {
            return EntryAnswer::unavailable();
        };
        if !matches!(&key.phase, Phase::Accepted { binding, .. } if binding.is_some() && binding == &snapshot.binding)
        {
            return EntryAnswer::unavailable();
        }
        let Some(entered) = super::decode_words(words) else {
            return EntryAnswer::refused("recovery_key_wrong");
        };
        let id = recovery_key_id(&entered);
        if let Some(needed) = needs_key_id.filter(|needed| *needed != id) {
            return EntryAnswer::Refused("recovery_other_key", Some(needed.into()));
        }
        if !key
            .earlier
            .as_ref()
            .is_some_and(|(digest, earlier)| digest == &plan && recovery_key_id(&earlier.key) == id)
        {
            key.earlier = Some((plan, EarlierKey::new(entered)));
        }
        EntryAnswer::Accepted
    }

    pub(super) fn begin(&self, source: (u16, u32)) -> Option<Ticket> {
        let mut slot = self.lock();
        if slot.closed {
            return None;
        }
        let (retained, cancelled) = watch::channel(());
        slot.revision = slot.revision.checked_add(1)?;
        slot.entry = Some(Entry {
            _retained: retained,
            source,
            data: None,
        });
        Some(Ticket {
            revision: slot.revision,
            cancelled,
        })
    }

    pub(crate) fn close_route(&self, source: (u16, u32)) {
        let mut slot = self.lock();
        if slot.entry.as_ref().is_some_and(|entry| {
            entry.source == source
                && !entry
                    .data
                    .as_ref()
                    .is_some_and(|key| matches!(key.phase, Phase::Accepted { .. }))
        }) {
            slot.entry = None;
        }
    }

    pub(super) fn revision(&self) -> u64 {
        self.lock().revision
    }

    #[cfg(test)]
    pub(super) fn retained_signal(&self) -> watch::Receiver<()> {
        self.lock().entry.as_ref().unwrap()._retained.subscribe()
    }

    pub(super) fn install(
        &self,
        revision: u64,
        id: String,
        key: RecoveryKey,
        account: String,
        now_ms: i64,
        now: Instant,
    ) -> bool {
        let mut slot = self.lock();
        if slot.revision != revision {
            return false;
        }
        let Some(entry) = slot.entry.as_mut() else {
            return false;
        };
        entry.data = Some(Key {
            key,
            earlier: None,
            account,
            preview_end: now + PREVIEW_TIME,
            forget_at_ms: now_ms.saturating_add(PREVIEW_TIME.as_millis() as i64),
            stopped_end: None,
            phase: Phase::Candidate {
                id,
                end: now + TRY_TIME,
                used: false,
            },
        });
        true
    }

    pub(super) fn accept(&self, revision: u64, account: Option<&str>) -> bool {
        let mut slot = self.lock();
        if slot.revision != revision {
            return false;
        }
        let Ok(key) = slot.key(account) else {
            return false;
        };
        if !matches!(key.phase, Phase::Candidate { used: true, .. }) {
            return false;
        }
        key.phase = Phase::Accepted {
            picked: None,
            binding: None,
        };
        true
    }

    pub(super) fn try_was_fetched(&self, revision: u64) -> bool {
        let mut slot = self.lock();
        if slot.revision != revision {
            return false;
        }
        let fetched = slot
            .entry
            .as_ref()
            .and_then(|entry| entry.data.as_ref())
            .is_some_and(|key| {
                matches!(key.phase, Phase::Candidate { used: true, .. }) && !key.expired()
            });
        if !fetched {
            slot.entry = None;
        }
        fetched
    }

    pub(super) fn forget(&self, revision: u64) {
        let mut slot = self.lock();
        if slot.revision == revision {
            slot.entry = None;
        }
    }

    pub(super) fn snapshot(
        &self,
        revision: u64,
        account: Option<&str>,
        fetch: Option<&Fetch>,
    ) -> Result<Snapshot, Refusal> {
        let mut slot = self.lock();
        if slot.revision != revision {
            return Err(Refusal::NeedsKey);
        }
        let key = slot.key(account)?;
        if let Some(request) = fetch {
            match (&key.phase, request) {
                (
                    Phase::Candidate {
                        id, used: false, ..
                    },
                    Fetch::Try(candidate),
                ) if id == candidate => (),
                (Phase::Candidate { .. }, _) | (_, Fetch::Try(_)) => return Err(Refusal::NeedsKey),
                _ => (),
            }
        }
        Ok(key.snapshot(revision))
    }

    /// Forgets a bound key when its run has ended. A stopped run can be continued, so its key
    /// stays for as long as an entered key waits for a run.
    pub(super) fn apply_run_status(&self, snapshot: &Snapshot, status: &RunStatus) {
        if snapshot.binding.is_none() {
            return;
        }
        let mut slot = self.lock();
        if slot.revision != snapshot.revision {
            return;
        }
        let Some(key) = slot
            .entry
            .as_mut()
            .and_then(|entry| entry.data.as_mut())
            .filter(|key| {
                matches!(&key.phase, Phase::Accepted { binding, .. } if binding == &snapshot.binding)
            })
        else {
            return;
        };
        match status {
            RunStatus::Active { .. } => key.stopped_end = None,
            RunStatus::Stopped => {
                key.stopped_end
                    .get_or_insert_with(|| Instant::now() + PREVIEW_TIME);
            }
            RunStatus::Ended => slot.entry = None,
            RunStatus::Inactive | RunStatus::Unavailable => (),
        }
    }

    pub(super) fn audit_event(
        &self,
        snapshot: &Snapshot,
        account: Option<&str>,
        request: &Fetch,
        active: Option<&Binding>,
    ) -> Result<RestoreKeyAudit, Refusal> {
        let mut slot = self.lock();
        if slot.revision != snapshot.revision {
            return Err(Refusal::NeedsKey);
        }
        let key = slot.key(account)?;
        let use_kind = key.admit_fetch(request, active)?;
        Ok(RestoreKeyAudit::new(&key.key, use_kind))
    }

    pub(super) fn release<T>(
        &self,
        snapshot: &Snapshot,
        account: Option<&str>,
        request: &Fetch,
        active: Option<&Binding>,
        handoff: impl FnOnce(Release<'_>) -> T,
    ) -> Result<T, Refusal> {
        let mut slot = self.lock();
        if slot.revision != snapshot.revision {
            return Err(Refusal::NeedsKey);
        }
        let key = slot.key(account)?;
        key.admit_fetch(request, active)?;
        let forget_at_ms = match (&mut key.phase, request) {
            (Phase::Accepted { binding, .. }, Fetch::Run(_)) => {
                *binding = active.cloned();
                None
            }
            (Phase::Accepted { picked, .. }, Fetch::Backup(backup)) => {
                *picked = Some(backup.clone());
                Some(key.forget_at_ms)
            }
            (Phase::Candidate { used, .. }, _) => {
                *used = true;
                Some(
                    key.forget_at_ms
                        .saturating_sub((PREVIEW_TIME - TRY_TIME).as_millis() as i64),
                )
            }
            _ => Some(key.forget_at_ms),
        };
        let derived = derive_engram_key(&key.key);
        let mut encoded = Secret::new([0u8; 43]).into_inner();
        URL_SAFE_NO_PAD
            .encode_slice(derived.expose(), &mut *encoded)
            .expect("32 bytes encode to 43 base64url bytes");
        let encoded = Secret::new(
            std::str::from_utf8(&*encoded)
                .expect("base64url is ASCII")
                .to_owned(),
        );
        Ok(handoff(Release {
            key_b64url: encoded,
            recovery_key_id: recovery_key_id(&key.key),
            account_id: &key.account,
            forget_at_ms,
            run: active.map(|a| a.run.as_str()),
            backup: active.map(|a| &a.backup),
        }))
    }
}
