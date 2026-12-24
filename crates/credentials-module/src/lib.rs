//! The one library target in this package, and it exists only for tests.
//!
//! The daemon is a binary (`ck-claustrum`) and so is the admin CLI. The federation
//! test harness needs to drive the daemon's own outbound client, its federation home
//! (the ingress side) and its admin surface (the federation admin ops) in-process,
//! and a test binary can only link a library target, so this library re-exports
//! the federation, identity, secret, and admin surface helpers. Moving the
//! daemon's code into a library to satisfy that would rewrite every module declaration
//! in `main.rs` for no other reason, and would make the whole daemon a public API
//! surface.
#![forbid(unsafe_code)]

// Only the hub test harness starts sync workers from this library.
macro_rules! sync_worker_modules {
    ($($visibility:vis mod $name:ident;)*) => {
        $(#[cfg(feature = "test-support")] $visibility mod $name;)*
    };
}

#[cfg(not(test))]
mod account_token_mint;
#[allow(dead_code)] // The daemon binary owns the confirmation dispatcher.
mod desktop_confirm;
pub mod error_class;
#[path = "federation/mod.rs"]
pub mod federation;
pub mod fleet_ops;
#[allow(dead_code)] // Only the daemon installs the route deadline in task-local storage.
mod grant_revoke_wait;
#[cfg(feature = "test-support")]
#[path = "federation/hub_tasks.rs"]
mod hub_tasks;
pub mod manifest_active_report;
pub mod manifest_identity;
#[cfg(not(test))]
pub mod operator_admission;
#[cfg(all(not(test), feature = "test-support"))]
#[path = "../tests/support/operator_confirmation.rs"]
pub mod operator_confirmation;
#[cfg(test)]
#[path = "../tests/support/phone_sample_pin.rs"]
mod phone_sample_pin;
mod plan_warnings;
#[allow(dead_code)] // The daemon binary also serves the alert sender's operations.
mod push_keys;
#[cfg(test)]
#[path = "../tests/fixtures/secret-fleet-readers-v1.1/check.rs"]
mod secret_fleet_samples;
pub mod secret_phone;
pub mod secret_use;

// Left out of this library's own unit-test build: the module's unit tests need the
// daemon's test helpers, and they already run in the daemon binary's test build.
#[cfg(not(test))]
#[path = "admin_surface.rs"]
pub mod admin_surface;
#[cfg(not(test))]
mod agent_move_writes;
#[cfg(not(test))]
mod agent_residence;
// The secrets switch's readiness checks, for the admin surface above and for the CLI's
// list of installed readers. Its unit tests run in the daemon binary's test build.
#[cfg(not(test))]
pub mod secret_switch_preflight;
#[cfg(not(test))]
mod supervisor_catalog;

/// Expose only mapped member IDs to the external Callosum test harness.
#[cfg(feature = "test-support")]
pub async fn observe_hub_bindings_for_test(
    store: std::sync::Arc<credentials_core::store::EncryptedStore>,
    client: federation::OutboundClient,
    own_box: &str,
    observed: tokio::sync::watch::Sender<Option<Vec<String>>>,
) {
    use federation::{hub_binding::run_binding_feed, sharing::run_with_pairing_snapshots};
    let (paired_tx, paired_rx) = tokio::sync::watch::channel(None);
    let (joins_tx, mut joins_rx) = tokio::sync::watch::channel(None);
    tokio::select! {
        _ = run_with_pairing_snapshots(store, client.clone(), None, Some(paired_tx)) => {},
        _ = run_binding_feed(own_box, client, paired_rx, joins_tx) => {},
        _ = async {
            while joins_rx.changed().await.is_ok() {
                let mapped = joins_rx.borrow_and_update().as_ref().map(|joined| {
                    joined.bindings().map(|binding| binding.member_id.clone()).collect()
                });
                observed.send_replace(mapped);
            }
        } => {},
    }
}

/// Run the sharing loop and log the device fingerprints of every roster it
/// publishes to the hub workers (`None` while it has no valid roster).
#[cfg(feature = "test-support")]
pub async fn record_pairing_snapshots_for_test(
    store: std::sync::Arc<credentials_core::store::EncryptedStore>,
    client: federation::OutboundClient,
    log: std::sync::Arc<std::sync::Mutex<Vec<Option<Vec<String>>>>>,
) {
    use federation::sharing::run_with_pairing_snapshots;
    let (paired_tx, mut paired_rx) = tokio::sync::watch::channel(None);
    tokio::select! {
        _ = run_with_pairing_snapshots(store, client, None, Some(paired_tx)) => {},
        _ = async {
            while paired_rx.changed().await.is_ok() {
                let devices = paired_rx.borrow_and_update().as_ref().map(|snapshot| {
                    snapshot.devices.iter().map(|(fingerprint, _)| fingerprint.clone()).collect()
                });
                log.lock().unwrap().push(devices);
            }
        } => {},
    }
}

#[cfg(feature = "test-support")]
pub mod hub_test_support {
    use std::{future::ready, sync::Arc};

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use credentials_core::store::EncryptedStore;

    use crate::federation::{
        hub::{
            stand_in::{DelayedWrite, StandIn, StandInClient},
            Hub, HubEntry, HubEvent, HubOperation, SHARED_LOGINS,
        },
        OutboundClient,
    };
    use crate::hub_tasks::{self, AbortOnDrop};

    const SYNC_BUCKET: &str = "vault-synced-items";

    pub fn record_manifest_report(
        store: &EncryptedStore,
        member_id: &str,
        body: &serde_json::Value,
    ) -> serde_json::Value {
        let report = crate::manifest_active_report::parse_active_report(body).unwrap();
        crate::manifest_active_report::record_own_manifest_active_report(store, member_id, &report)
    }

    /// One shared hub, with a separate connection signal for each vault.
    pub struct HubFixture(StandIn);

    impl Default for HubFixture {
        fn default() -> Self {
            Self(StandIn::new())
        }
    }

    impl HubFixture {
        pub fn start_vault(
            &self,
            store: Arc<EncryptedStore>,
            outbound: OutboundClient,
            box_id: &str,
        ) -> RunningVault {
            let client = self.0.client(box_id);
            let hub: Arc<dyn Hub> = Arc::new(client.clone());
            let guards = hub_tasks::start(
                store,
                outbound,
                ready(Some(hub)),
                None,
                Arc::default(),
                Arc::default(),
            );
            RunningVault {
                client,
                _guards: guards,
            }
        }

        /// Start a vault whose hub connection stays pending until the returned
        /// sender fires, the shape of a restart while the hub is unreachable.
        pub fn start_vault_pending(
            &self,
            store: Arc<EncryptedStore>,
            outbound: OutboundClient,
            box_id: &str,
        ) -> (RunningVault, tokio::sync::oneshot::Sender<()>) {
            let client = self.0.client(box_id);
            let hub: Arc<dyn Hub> = Arc::new(client.clone());
            let (release, released) = tokio::sync::oneshot::channel();
            let connected = async move { released.await.ok().map(|()| hub) };
            let guards = hub_tasks::start(
                store,
                outbound,
                connected,
                None,
                Arc::default(),
                Arc::default(),
            );
            (
                RunningVault {
                    client,
                    _guards: guards,
                },
                release,
            )
        }

        pub fn set_online(&self, online: bool) {
            self.0.set_online(online);
        }

        pub fn reset_shared_logins(&self) {
            self.0.reset_bucket(SHARED_LOGINS, &[]);
        }

        pub fn has_login_list(&self, home_box: &str, member_box: &str) -> bool {
            self.0
                .entry(SHARED_LOGINS, &format!("{home_box}.{member_box}"))
                .unwrap()
                .is_some()
        }

        pub fn sync_revision(&self, writer_box: &str, recipient_box: &str) -> Option<u64> {
            let key = format!("{writer_box}.{recipient_box}");
            self.0
                .entry(SYNC_BUCKET, &key)
                .unwrap()
                .map(|entry| entry.revision)
        }

        /// Remove a writer's list, as if the hub had lost it.
        pub fn lose_sync_entry(&self, writer_box: &str, recipient_box: &str) {
            let key = format!("{writer_box}.{recipient_box}");
            self.0.delete(SYNC_BUCKET, &key).unwrap();
        }

        /// Install raw bytes on the test hub, optionally using the previous value as a fixture.
        pub async fn rewrite_sync_entry(
            &self,
            key: &str,
            replace: impl FnOnce(Option<&[u8]>) -> Vec<u8>,
        ) {
            let current = self.0.entry(SYNC_BUCKET, key).unwrap();
            let value = replace(current.as_ref().map(|entry| entry.value.as_slice()));
            let client = self.0.client("test-fixture");
            match current {
                Some(entry) => client.update(SYNC_BUCKET, key, value, entry.revision).await,
                None => client.create(SYNC_BUCKET, key, value).await,
            }
            .unwrap();
        }

        /// Open a captured entry with the recipient's key, even after its pairing is gone.
        pub fn open_sync_entry(
            &self,
            writer_box: &str,
            recipient_box: &str,
            recipient: &EncryptedStore,
        ) -> Option<serde_json::Value> {
            let key = format!("{writer_box}.{recipient_box}");
            let entry = self.0.entry(SYNC_BUCKET, &key).unwrap()?;
            Some(Self::open_entry(&entry, recipient))
        }

        /// Observe the named stream, including its current entry if it already matches.
        pub async fn wait_for_sync_entry(
            &self,
            writer_box: &str,
            recipient_box: &str,
            recipient: &EncryptedStore,
            after: u64,
            mut matches: impl FnMut(&serde_json::Value) -> bool,
        ) -> serde_json::Value {
            let key = format!("{writer_box}.{recipient_box}");
            let client = self.0.client(recipient_box);
            let mut watch = client.watch_bucket(SYNC_BUCKET).await.unwrap();
            loop {
                if let HubEvent::Entry(entry) = watch.next().await.unwrap().unwrap() {
                    if entry.key == key
                        && entry.operation == HubOperation::Put
                        && entry.revision > after
                    {
                        let list = Self::open_entry(&entry, recipient);
                        if matches(&list) {
                            return list;
                        }
                    }
                }
            }
        }

        fn open_entry(entry: &HubEntry, recipient: &EncryptedStore) -> serde_json::Value {
            assert_eq!(entry.operation, HubOperation::Put);
            let envelope: serde_json::Value = serde_json::from_slice(&entry.value).unwrap();
            let body: serde_json::Value =
                serde_json::from_str(envelope["body"].as_str().unwrap()).unwrap();
            let decode = |field: &str| STANDARD.decode(body[field].as_str().unwrap()).unwrap();
            let plaintext = recipient
                .open_sync_entry(
                    &decode("enc_b64"),
                    &decode("ciphertext_b64"),
                    body["aad"].as_str().unwrap().as_bytes(),
                )
                .expect("hub entry opens with the recipient's sync key");
            serde_json::from_slice(plaintext.as_ref()).unwrap()
        }

        pub fn hold_sync_write(&self, writer_box: &str, recipient_box: &str) -> HeldSyncWrite {
            HeldSyncWrite(
                self.0
                    .delay_next_write(SYNC_BUCKET, &format!("{writer_box}.{recipient_box}")),
            )
        }

        pub fn reset_sync(&self) {
            self.0.reset_bucket(SYNC_BUCKET, &[]);
        }

        pub fn remove_sync_key(&self, box_id: &str) {
            let key = format!("{box_id}.key");
            let entry = self
                .0
                .entry(SYNC_BUCKET, &key)
                .unwrap()
                .expect("published sync key");
            assert_eq!(entry.operation, HubOperation::Put);
            self.0.delete(SYNC_BUCKET, &key).unwrap();
        }
    }

    pub struct HeldSyncWrite(DelayedWrite);

    impl HeldSyncWrite {
        pub async fn wait_parked(&mut self) {
            self.0.wait_parked().await;
        }

        pub async fn deliver(self) {
            self.0.deliver().await.unwrap();
        }
    }

    pub struct RunningVault {
        client: StandInClient,
        _guards: [AbortOnDrop; 2],
    }

    impl RunningVault {
        pub fn replace_connection(&self) {
            self.client.replace_connection();
        }
    }
}
