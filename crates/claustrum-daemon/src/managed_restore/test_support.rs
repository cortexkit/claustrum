use std::{cell::RefCell, path::Path};

use cortexkit_restore::{
    plan::Plan,
    run::{Phase, RestoreRunReply, RunState, Step, OP_RESTORE_RUN},
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::MODULE_ID,
    store::EncryptedStore,
    test_support::{open_ready_sqlite, TestTempDir},
    MasterKey,
};
use serde_json::json;

use super::destination::Destination;

pub(super) const RUN: &str = "rr_9da95001c17845e88500869270afb3ab";
pub(super) const MACHINE: &str = "synthetic-here-machine";
pub(super) const ACCOUNT: &str = "synthetic-restore-account";
pub(super) const NAMESPACE: &str = "synthetic-restore-namespace";
pub(super) const BACKUP_DEVICE: &str = "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d";
pub(super) const MANIFEST_ID: &str = "acacacacacacacacacacacacacacacac";
pub(super) const COMMIT_HASH: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
pub(super) const DOCUMENT_SHA256: &str =
    "2222222222222222222222222222222222222222222222222222222222222222";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RestoreEvent {
    CopyVerified,
}

#[derive(Default)]
struct RestoreControls {
    fail_scratch_removal: bool,
    events: Vec<RestoreEvent>,
    on_copy_verified: Option<Box<dyn FnOnce()>>,
}

thread_local! {
    static RESTORE_CONTROLS: RefCell<Option<RestoreControls>> = const { RefCell::new(None) };
}

pub(super) fn with_restore_controls<T>(
    fail_scratch_removal: bool,
    run: impl FnOnce() -> T,
) -> (T, Vec<RestoreEvent>) {
    with_controls(
        RestoreControls {
            fail_scratch_removal,
            ..RestoreControls::default()
        },
        run,
    )
}

pub(super) fn with_copy_verified_observer<T>(
    observer: impl FnOnce() + 'static,
    run: impl FnOnce() -> T,
) -> (T, Vec<RestoreEvent>) {
    with_controls(
        RestoreControls {
            on_copy_verified: Some(Box::new(observer)),
            ..RestoreControls::default()
        },
        run,
    )
}

fn with_controls<T>(controls: RestoreControls, run: impl FnOnce() -> T) -> (T, Vec<RestoreEvent>) {
    struct Reset(Option<RestoreControls>);
    impl Drop for Reset {
        fn drop(&mut self) {
            RESTORE_CONTROLS.set(self.0.take());
        }
    }
    let _reset = Reset(RESTORE_CONTROLS.replace(Some(controls)));
    let result = run();
    let events = RESTORE_CONTROLS.take().unwrap().events;
    (result, events)
}

pub(super) fn record_restore_event(event: RestoreEvent) {
    let observer = RESTORE_CONTROLS.with_borrow_mut(|controls| {
        let controls = controls.as_mut()?;
        let observer = if event == RestoreEvent::CopyVerified {
            controls.on_copy_verified.take()
        } else {
            None
        };
        controls.events.push(event);
        observer
    });
    // Drop the borrow before the observer runs; it may do more restore work that records events.
    if let Some(observer) = observer {
        observer();
    }
}

pub(super) fn scratch_removal_fails() -> bool {
    RESTORE_CONTROLS.with_borrow(|controls| {
        controls
            .as_ref()
            .is_some_and(|controls| controls.fail_scratch_removal)
    })
}

pub(super) struct TestDestination {
    store: EncryptedStore,
    descriptor: StorageDescriptor,
    root: TestTempDir,
}

impl TestDestination {
    pub(super) fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("managed-restore-{label}"));
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_str().unwrap().into(),
            },
        };
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([37; 32])).unwrap();
        Self {
            store,
            descriptor,
            root,
        }
    }

    pub(super) fn destination(&self) -> Destination<'_> {
        Destination::new(&self.store, &self.descriptor, MACHINE, ACCOUNT)
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }
}

pub(super) fn running_reply(
    phase: Phase,
    folder: &Path,
    destination: &Destination<'_>,
) -> RestoreRunReply {
    let plan = Plan::from_value(json!({
        "schema": "cortexkit.restore-plan/v1",
        "this_computer": false,
        "lost": {"machine_id": "synthetic-lost-machine", "name": "Replacement fixture"},
        "here": {"machine_id": MACHINE},
        "joined": false,
        "backup": {
            "account_id": ACCOUNT,
            "commit_hash": COMMIT_HASH,
            "device": BACKUP_DEVICE,
            "manifest_id": MANIFEST_ID,
            "made_at_ms": 1,
        },
        "modules": [{
            "module": MODULE_ID,
            "version": "1.0.0",
            "how": "running",
            "entries": ["claustrum/store", "claustrum/recovery"],
        }],
        "secrets": {"claustrum": ["fixture."]},
    }))
    .unwrap();
    RestoreRunReply {
        op: OP_RESTORE_RUN.into(),
        run: RUN.into(),
        state: RunState::Running,
        confirmed_at_ms: Some(2),
        plan_sha256: Some(plan.canonical_digest().unwrap()),
        plan: Some(plan),
        step: Some(Step {
            module: MODULE_ID.into(),
            phase,
            folder: Some(folder.to_owned()),
            document_sha256: Some(DOCUMENT_SHA256.into()),
            storage: Some(serde_json::to_value(destination.descriptor()).unwrap()),
            ..Step::default()
        }),
        extra: Default::default(),
    }
}
