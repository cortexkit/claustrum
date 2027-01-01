//! This computer's own keys for the two sources of GitHub events.

use crate::account_token_mint::{candidate_of, verify_machine_key, Machine, VerifiedMachineKey};
use crate::read_surface::{ReadError, ReadSurface};
use credentials_core::{
    admin_ops::{RelayKeyAction, RelayKeyArgs},
    engine::RefreshEngine,
    resolver::{read_owner_only_file, MasterKeyError},
    store::{is_relay_own_id, RelaySource, ScopedInventorySnapshot},
};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::Notify;

#[path = "relay_own_decision.rs"]
mod decision;
#[path = "relay_own_http.rs"]
mod http;
#[path = "relay_own_worker.rs"]
mod worker;
pub(crate) use worker::run;

#[derive(Default)]
pub(crate) struct RelayKeys {
    pub(crate) wake: Notify,
    requests: OnceLock<tokio::sync::mpsc::Sender<worker::OperatorLook>>,
    last: Mutex<[Option<decision::Reason>; 2]>,
    path: OnceLock<Option<PathBuf>>,
}

impl RelayKeys {
    pub(crate) async fn command(
        &self,
        engine: &Arc<RefreshEngine>,
        args: RelayKeyArgs,
    ) -> Option<serde_json::Value> {
        use decision::{Intent, Reason};
        let last = || {
            self.last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)[worker::slot(args.source)]
        };
        let status = async |reason| {
            let key = Arc::clone(engine);
            let path = self.path.get().cloned().flatten();
            let local = tokio::task::spawn_blocking(move || machine(&key, path.as_deref()))
                .await
                .unwrap_or(LocalMachine::Unreadable);
            worker::local_status(Arc::clone(engine.store()), local, args.source, reason).await
        };
        let result = if args.action == RelayKeyAction::Status {
            status(last()).await
        } else {
            let (reply, result) = tokio::sync::oneshot::channel();
            let intent = match args.action {
                RelayKeyAction::Ensure => Intent::Ensure,
                RelayKeyAction::Replace => Intent::Replace,
                RelayKeyAction::Status => unreachable!("handled above"),
            };
            match self.requests.get()?.try_send(worker::OperatorLook {
                source: args.source,
                intent,
                reply,
            }) {
                Ok(()) => match tokio::time::timeout(
                    worker::LOOK_TIMEOUT - Duration::from_secs(1),
                    result,
                )
                .await
                {
                    Ok(Ok(reply)) => reply,
                    Ok(Err(_)) => return None,
                    Err(_) => status(Some(Reason::Waiting)).await,
                },
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    status(Some(Reason::Waiting)).await
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return None,
            }
        };
        serde_json::to_value(result).ok()
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

pub(super) enum LocalMachine {
    SignedOut,
    Unreadable,
    SignedIn {
        identity: String,
        key: VerifiedMachineKey,
    },
}

pub(super) fn machine(engine: &RefreshEngine, path: Option<&Path>) -> LocalMachine {
    let Some(path) = path else {
        return LocalMachine::Unreadable;
    };
    let bytes = match read_owner_only_file(path, 8192) {
        Ok(bytes) => bytes,
        Err(MasterKeyError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            // A missing file by itself is ambiguous if its directory cannot be read.
            return match path.parent().map(std::fs::read_dir) {
                Some(Ok(_)) => LocalMachine::SignedOut,
                Some(Err(error)) if error.kind() == ErrorKind::NotFound => LocalMachine::SignedOut,
                _ => LocalMachine::Unreadable,
            };
        }
        Err(_) => return LocalMachine::Unreadable,
    };
    let Some(machine) = Machine::read(&bytes) else {
        return LocalMachine::Unreadable;
    };
    let Ok(candidate) = candidate_of(engine, machine) else {
        return LocalMachine::Unreadable;
    };
    let identity = candidate.identity.clone();
    match verify_machine_key(engine, candidate) {
        Ok(key) => LocalMachine::SignedIn { identity, key },
        Err(_) => LocalMachine::Unreadable,
    }
}

fn binding(machine: &LocalMachine) -> Option<(&str, &str)> {
    match machine {
        LocalMachine::SignedIn { key, .. } => Some((&key.account, &key.key_id)),
        _ => None,
    }
}

pub(crate) fn require_visible(
    surface: &ReadSurface,
    path: Option<&Path>,
    id: &str,
    served: Option<(u64, &str)>,
) -> Result<(), ReadError> {
    let Some(source) = RelaySource::from_entry_id(id) else {
        return if is_relay_own_id(id) {
            Err(ReadError::NotFound)
        } else {
            Ok(())
        };
    };
    let own = source.own_id() == id;
    let local = own.then(|| machine(surface.engine(), path));
    match surface.store().relay_scoped_visible(
        source,
        own,
        local.as_ref().and_then(binding),
        served,
    ) {
        Ok(true) => Ok(()),
        Ok(false) => Err(ReadError::NotFound),
        Err(_) => Err(ReadError::StoreError),
    }
}

pub(crate) fn filter_inventory(
    surface: &ReadSurface,
    path: Option<&Path>,
    snapshot: &mut ScopedInventorySnapshot,
) -> Result<(), ReadError> {
    let has_own = snapshot
        .list
        .rows
        .iter()
        .any(|row| is_relay_own_id(&row.id));
    let local = has_own.then(|| machine(surface.engine(), path));
    let machine = local.as_ref().and_then(binding);
    for source in RelaySource::ALL {
        if !snapshot
            .list
            .rows
            .iter()
            .any(|row| RelaySource::from_entry_id(&row.id) == Some(source))
            && !snapshot
                .key_versions
                .iter()
                .any(|(id, _)| RelaySource::from_entry_id(id) == Some(source))
        {
            continue;
        }
        let knowledge = surface
            .store()
            .relay_knowledge(source)
            .map_err(|_| ReadError::StoreError)?;
        snapshot.list.rows.retain(|row| {
            if row.id == source.own_id() {
                knowledge.own_visible(machine, row.record_version, &row.incarnation)
            } else {
                row.id != source.shared_id() || knowledge.off_since_ms.is_none()
            }
        });
    }
    snapshot
        .list
        .rows
        .retain(|row| !is_relay_own_id(&row.id) || RelaySource::from_entry_id(&row.id).is_some());
    // Relay credentials are opaque, not signing keys. Leave their names out of the
    // signing-key digest, even if an old vault stored a relay name with the wrong kind.
    snapshot
        .key_versions
        .retain(|(id, _)| RelaySource::from_entry_id(id).is_none() && !is_relay_own_id(id));
    Ok(())
}
