use std::{
    collections::{hash_map::Entry, HashMap},
    sync::{Arc, Mutex},
};

use credentials_core::store::agent_moves::BusyReason;
use tokio::sync::Notify;

enum Activity {
    Creating(usize),
    // The library builds the GitHub App admin surface, but only the daemon
    // receives participant calls and acquires the prepare fence.
    #[allow(dead_code)]
    Preparing(String),
}

#[derive(Default)]
struct Writes {
    agents: HashMap<String, Activity>,
    incoming_slug: Option<String>,
}

/// Clones share the same locks.
#[derive(Clone, Default)]
pub(crate) struct AgentAppWrites(Arc<Mutex<Writes>>, Arc<Notify>);

pub(crate) struct AppWrite {
    agents: Vec<String>,
    incoming_slug: bool,
    locks: Arc<Mutex<Writes>>,
    changed: Arc<Notify>,
}

impl Drop for AppWrite {
    fn drop(&mut self) {
        let mut locked = self.locks.lock().unwrap();
        if self.incoming_slug {
            locked.incoming_slug = None;
        }
        for agent in &self.agents {
            if let Some(Activity::Creating(count)) = locked.agents.get_mut(agent) {
                *count -= 1;
                if *count > 0 {
                    continue;
                }
            }
            locked.agents.remove(agent);
        }
        drop(locked);
        self.changed.notify_one();
    }
}

impl AgentAppWrites {
    /// Wait until this vault may have got an App: one was saved, or a Fonso moved. An
    /// announcement that nobody waits for is kept for the next call.
    pub(crate) async fn changed(&self) {
        self.1.notified().await;
    }

    #[allow(dead_code)] // Only the daemon serves the calls that move a Fonso.
    pub(crate) fn announce_move(&self) {
        self.1.notify_one();
    }

    #[allow(dead_code)]
    pub(crate) fn busy(&self, agent: &str) -> bool {
        matches!(
            self.0.lock().unwrap().agents.get(agent),
            Some(Activity::Creating(_))
        )
    }

    pub(crate) fn begin_create(&self, agent: &str) -> Result<AppWrite, String> {
        let mut locks = self.0.lock().unwrap();
        if let Some(cut) = &locks.incoming_slug {
            return Err(cut.clone());
        }
        match locks.agents.entry(agent.into()) {
            Entry::Vacant(slot) => {
                slot.insert(Activity::Creating(1));
            }
            Entry::Occupied(mut slot) => match slot.get_mut() {
                Activity::Creating(count) => *count += 1,
                Activity::Preparing(cut) => return Err(cut.clone()),
            },
        }
        Ok(AppWrite {
            agents: vec![agent.into()],
            incoming_slug: false,
            locks: Arc::clone(&self.0),
            changed: Arc::clone(&self.1),
        })
    }

    #[allow(dead_code)]
    pub(crate) fn begin_prepare(
        &self,
        agents: Vec<String>,
        cut: &str,
    ) -> Result<AppWrite, Vec<(String, BusyReason)>> {
        self.begin_cut(agents, cut, false)
    }

    #[allow(dead_code)]
    pub(crate) fn begin_import(
        &self,
        agents: Vec<String>,
        cut: &str,
        has_items: bool,
    ) -> Result<AppWrite, Vec<(String, BusyReason)>> {
        self.begin_cut(agents, cut, has_items)
    }

    fn begin_cut(
        &self,
        agents: Vec<String>,
        cut: &str,
        incoming_slug: bool,
    ) -> Result<AppWrite, Vec<(String, BusyReason)>> {
        let mut locks = self.0.lock().unwrap();
        // GitHub returns the slug only after consuming the manifest code. Don't
        // stage a possible slug while any conversion could still return it.
        if incoming_slug {
            let reason = if locks
                .agents
                .values()
                .any(|activity| matches!(activity, Activity::Creating(_)))
            {
                Some(BusyReason::Creating)
            } else if locks.incoming_slug.is_some() {
                Some(BusyReason::OtherMove)
            } else {
                None
            };
            if let Some(reason) = reason {
                return Err(agents.into_iter().map(|agent| (agent, reason)).collect());
            }
        }
        let blocked: Vec<_> = agents
            .iter()
            .filter_map(|agent| match locks.agents.get(agent) {
                Some(Activity::Creating(_)) => Some((agent.clone(), BusyReason::Creating)),
                Some(Activity::Preparing(_)) => Some((agent.clone(), BusyReason::OtherMove)),
                None => None,
            })
            .collect();
        if !blocked.is_empty() {
            return Err(blocked);
        }
        locks.agents.extend(
            agents
                .iter()
                .map(|agent| (agent.clone(), Activity::Preparing(cut.into()))),
        );
        if incoming_slug {
            locks.incoming_slug = Some(cut.into());
        }
        Ok(AppWrite {
            agents,
            incoming_slug,
            locks: Arc::clone(&self.0),
            changed: Arc::clone(&self.1),
        })
    }
}
