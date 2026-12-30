use super::{EncryptedStore, Refusal, SecretProgramPlaceOwner, SecretProgramReadingTicket};
use crate::program_place_reading::{ProgramReadError, ProgramReading};
use serde_json::Value;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::task::{spawn, spawn_blocking, JoinHandle};

// Every online list on this vault shows the same machine-local places. While
// a refresh is running, repeated lists use the cache rather than queueing work.
static REFRESHING: AtomicBool = AtomicBool::new(false);

struct RefreshGuard;

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        REFRESHING.store(false, Ordering::Release);
    }
}

type Observation = (
    SecretProgramReadingTicket,
    Result<ProgramReading, ProgramReadError>,
);

impl EncryptedStore {
    /// Start a best-effort refresh after the list reply has been captured.
    /// The caller can send that reply without waiting for any file inspection.
    pub fn refresh_listed_program_places(self: &Arc<Self>, machine: Option<&str>, reply: &Value) {
        let _ = self.start_listed_program_refresh(machine, reply, |ticket| async move {
            let result = ticket.read_for_list().await;
            (ticket, result)
        });
    }

    pub(super) fn start_listed_program_refresh<F>(
        self: &Arc<Self>,
        machine: Option<&str>,
        reply: &Value,
        read: impl Fn(SecretProgramReadingTicket) -> F + Send + 'static,
    ) -> Option<JoinHandle<()>>
    where
        F: Future<Output = Observation> + Send,
    {
        let machine = machine?;
        let entries = ["secrets", "program_secrets"]
            .into_iter()
            .filter_map(|field| reply[field].as_array())
            .flatten()
            .filter_map(|row| {
                Some((
                    row["name"].as_str()?,
                    row["incarnation"].as_str()?,
                    row["programs"].as_array()?,
                ))
            })
            .flat_map(|(name, incarnation, places)| {
                places
                    .iter()
                    .filter_map(move |place| Some((name, incarnation, place["place_id"].as_str()?)))
            });
        let mut entries = entries.peekable();
        entries.peek()?;
        REFRESHING
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let guard = RefreshGuard;
        let entries: Vec<_> = entries
            .map(|(name, incarnation, id)| (name.to_owned(), incarnation.to_owned(), id.to_owned()))
            .collect();
        let machine = Arc::<str>::from(machine);
        // A refresh must not keep an old vault's writer lease across file I/O.
        let store = Arc::downgrade(self);
        Some(spawn(async move {
            let _guard = guard;
            for (name, incarnation, id) in entries {
                let Some(active) = store.upgrade() else { break };
                let machine = Arc::clone(&machine);
                let ticket = spawn_blocking(move || {
                    active.begin_secret_program_reading(
                        SecretProgramPlaceOwner {
                            machine_id: Some(&machine),
                            name: &name,
                            incarnation: &incarnation,
                        },
                        &id,
                    )
                })
                .await;
                let ticket = match ticket {
                    Ok(Ok(ticket)) => ticket,
                    Ok(Err(Refusal::NotFound | Refusal::RowChanged)) => continue,
                    _ => break,
                };
                let (ticket, reading) = read(ticket).await;
                let reading = match reading {
                    Ok(reading) => reading,
                    Err(ProgramReadError::Busy | ProgramReadError::UnsupportedPlatform) => break,
                    Err(ProgramReadError::ChangedDuringRead | ProgramReadError::InvalidPath) => {
                        continue;
                    }
                };
                let Some(active) = store.upgrade() else { break };
                if !matches!(
                    spawn_blocking(move || active.complete_secret_program_reading(ticket, &reading))
                        .await,
                    Ok(Ok(_))
                ) {
                    break;
                }
            }
        }))
    }
}
