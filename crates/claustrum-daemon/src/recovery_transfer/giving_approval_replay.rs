//! Replays start after admission: recorded statements do not bind any signed start.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

use credentials_core::{
    recovery_transfer::{
        decode_card_statement, transfer_card, AnswerAt, Endpoint, RefusalCode, RequestBody,
    },
    store::{approver_key::HeldApproverKey, EncryptedStore, RecoveryTransferWithdrawal},
};
use serde_json::{json, Value};

use super::{
    approvals::{Evidence, Prepared, Step, Work},
    Giving, GivingService, MutationAction, Phase, RequestClock, RequestKey, Reservation,
    StatementTimes,
};
use crate::{
    federation::OutboundClient,
    recovery_transfer::{
        approval_pass::{readers, Pass},
        approvals::{DesktopProof, DesktopSigner, Signers},
        desktop_sign::TransferKey,
    },
};

pub(crate) struct Replay {
    giving: Arc<GivingService>,
    key: RequestKey,
    current: Arc<Mutex<Signers>>,
}

pub(crate) struct HeldGiving {
    release: tokio::sync::oneshot::Sender<()>,
    worker: tokio::task::JoinHandle<()>,
}

impl GivingService {
    pub(crate) fn set_test_wall(&self, wall_ms: u64) {
        self.replay_wall_ms
            .as_ref()
            .unwrap()
            .store(wall_ms, Ordering::SeqCst);
    }
}

impl crate::recovery_transfer::PeerEvidence {
    pub(crate) fn set_test_transfer_key(&self, scalar: &[u8; 32]) -> HeldApproverKey {
        let key = TransferKey::fixed(scalar);
        let public = HeldApproverKey {
            public_key: key.signer.public_key.clone(),
            fingerprint: key.signer.fingerprint.clone(),
            registered: true,
        };
        *self.transfer_key.lock().unwrap() = Some(Arc::new(key));
        public
    }

    pub(crate) fn use_test_wall(&self, wall_ms: u64) {
        let giving = Arc::new(GivingService {
            state: Mutex::new(Giving::new("42".repeat(16))),
            wake: Default::default(),
            replay_wall_ms: Some(AtomicU64::new(wall_ms)),
        });
        assert!(self.giving.set(Some(giving)).is_ok());
    }
}

impl HeldGiving {
    pub(crate) async fn release(self) {
        self.release.send(()).unwrap();
        self.worker.await.unwrap();
    }
}

impl Replay {
    pub(crate) fn install_waiting_desktop(
        &self,
        peers: &crate::recovery_transfer::PeerEvidence,
        store: &EncryptedStore,
        card_id: &str,
    ) {
        assert!(peers.giving.set(Some(Arc::clone(&self.giving))).is_ok());
        self.giving
            .with_giving(|giving, now| {
                let job = giving.approval_jobs(now).pop().unwrap();
                let filed = giving.record_filing(
                    store,
                    &job,
                    &job.prepared.signers,
                    credentials_core::recovery_transfer::AnswerAt {
                        phone: false,
                        local_desktop: true,
                    },
                    now,
                )?;
                assert!(giving.filed_id(&filed, card_id, now).is_some());
                Ok(())
            })
            .map_err(|refusal| refusal.code)
            .unwrap();
    }

    pub(crate) fn has_desktop_proof(&self) -> bool {
        self.giving
            .with_giving(|giving, _| {
                Ok(giving
                    .entry(&self.key)
                    .ok()
                    .and_then(|entry| entry.approval.as_ref())
                    .is_some_and(Work::has_desktop_proof))
            })
            .map_err(|refusal| refusal.code)
            .unwrap()
    }

    pub(crate) async fn hold_giving(&self) -> HeldGiving {
        let giving = Arc::clone(&self.giving);
        let (locked, acquired) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            giving
                .with_giving(|_, _| {
                    locked.send(()).unwrap();
                    let _ = released.blocking_recv();
                    Ok(())
                })
                .map_err(|refusal| refusal.code)
                .unwrap();
        });
        acquired.await.unwrap();
        HeldGiving { release, worker }
    }

    pub(crate) fn new(statement: &str, roster: &Value, desktop: Option<HeldApproverKey>) -> Self {
        let statement = decode_card_statement(statement).unwrap();
        let card = transfer_card(&statement).unwrap();
        let key = RequestKey {
            id: card.request_id.clone(),
            digest: card.request_sha256.clone(),
        };
        let giving = Giving::new("42".repeat(16));
        let sender = Endpoint {
            computer: card.sender.computer.clone(),
            machine_id: card.sender.machine_id.clone(),
            name: card.sender.name.clone(),
        };
        let receiver = Endpoint {
            computer: card.receiver.computer.clone(),
            machine_id: card.receiver.machine_id.clone(),
            name: card.receiver.name.clone(),
        };
        let times = StatementTimes {
            issued_at_ms: card.issued_at_ms,
            expires_at_ms: card.expires_at_ms,
        };
        let body = RequestBody {
            v: RequestBody::VERSION.to_owned(),
            action: MutationAction::Start,
            request_id: key.id.clone(),
            process_id: giving.process_id().to_owned(),
            sender_binding_sha256: "31".repeat(32),
            sender,
            receiver,
            fleet_id: card.fleet_id.clone(),
            sender_key_id: "39".repeat(8),
            receiver_key_id: "43".repeat(8),
            recovery_key_id: card.recovery_key_id.clone(),
            receive_key_b64url: None,
            request_sha256: None,
            issued_at_ms: times.issued_at_ms,
            expires_at_ms: times.expires_at_ms,
        };
        let signers = Signers::from_roster(roster, replay_desktop(desktop)).unwrap();
        let current = Arc::new(Mutex::new(signers.clone()));
        let service = Arc::new(GivingService {
            state: Mutex::new(giving),
            wake: Default::default(),
            replay_wall_ms: Some(AtomicU64::new(times.issued_at_ms)),
        });
        service
            .with_giving(|giving, now| {
                giving.reservations.insert(
                    key.id.clone(),
                    Reservation {
                        body,
                        key: key.clone(),
                        clock: RequestClock::at_observation(now, times),
                        released: false,
                        phase: Phase::Requesting,
                        approval: Some(Work::new(Prepared {
                            evidence: Evidence::Replay(Arc::clone(&current)),
                            signers,
                            statement,
                        })),
                    },
                );
                Ok(())
            })
            .map_err(|refusal| refusal.code)
            .unwrap();
        Self {
            giving: service,
            key,
            current,
        }
    }

    pub(crate) fn set_current(&self, roster: &Value, desktop: Option<HeldApproverKey>) {
        *self.current.lock().unwrap() =
            Signers::from_roster(roster, replay_desktop(desktop)).unwrap();
    }

    pub(crate) fn clock(&self, wall_ms: u64) {
        self.giving
            .replay_wall_ms
            .as_ref()
            .unwrap()
            .store(wall_ms, Ordering::SeqCst);
    }

    pub(crate) fn pass(&self, store: Arc<EncryptedStore>, outbound: OutboundClient) -> Pass {
        Pass::new(store, outbound, Arc::default()).with_giving_for_replay(Arc::clone(&self.giving))
    }

    pub(crate) fn restarted_pass(
        &self,
        store: Arc<EncryptedStore>,
        outbound: OutboundClient,
    ) -> Pass {
        let giving = Arc::new(GivingService {
            state: Mutex::new(Giving::new("43".repeat(16))),
            wake: Default::default(),
            replay_wall_ms: Some(AtomicU64::new(
                self.giving
                    .sample()
                    .map_err(|refusal| refusal.code)
                    .unwrap()
                    .wall_ms,
            )),
        });
        Pass::new(store, outbound, Arc::default()).with_giving_for_replay(giving)
    }

    pub(crate) fn state(&self) -> (Value, Option<String>, Option<RefusalCode>) {
        self.giving
            .with_giving(|giving, now| {
                giving.maintain(now);
                let receipt = giving.entry(&self.key)?.receipt();
                Ok((json!(receipt.state), receipt.card_id, receipt.reason))
            })
            .map_err(|refusal| refusal.code)
            .unwrap()
    }

    pub(crate) fn answer_at(&self) -> Value {
        self.giving
            .with_giving(|giving, _| {
                Ok(serde_json::to_value(giving.entry(&self.key)?.receipt().answer_at).unwrap())
            })
            .map_err(|refusal| refusal.code)
            .unwrap()
    }

    pub(crate) fn claim(&self) -> Option<String> {
        self.giving
            .with_giving(|giving, now| {
                Ok(giving.claim_allow(&self.key, now).map(|claim| {
                    assert!(giving.claim_is_current(&self.key, &claim, now));
                    claim.fingerprint.clone()
                }))
            })
            .map_err(|refusal| refusal.code)
            .unwrap()
    }

    pub(crate) fn cancel(&self) {
        self.giving
            .with_giving(|giving, now| {
                giving.finish_open(&self.key, super::FinalState::Cancelled, now);
                Ok(())
            })
            .map_err(|refusal| refusal.code)
            .unwrap();
    }

    pub(crate) fn desktop_proof(&self, id: &str, envelope_b64url: &str, fingerprint: &str) -> bool {
        self.giving
            .with_giving(|giving, now| {
                Ok(giving.keep_desktop_proof(
                    &self.key,
                    id,
                    DesktopProof {
                        envelope_b64url: envelope_b64url.into(),
                        fingerprint: fingerprint.into(),
                    },
                    now,
                ))
            })
            .map_err(|refusal| refusal.code)
            .unwrap()
    }

    pub(crate) fn prior_filing(&self, store: &EncryptedStore, expected: &Value) {
        self.giving
            .with_giving(|giving, now| {
                let job = giving.approval_jobs(now).pop().unwrap();
                let signers = &job.prepared.signers;
                let payload = &expected["vault_recovery_transfer"];
                let at = AnswerAt {
                    phone: !payload["eligible_devices"].as_array().unwrap().is_empty(),
                    local_desktop: payload["local_desktop"].as_bool().unwrap(),
                };
                let sent = giving.record_filing(store, &job, signers, at, now)?;
                let Step::Recover(filed) = sent.step else {
                    panic!("expected a single filing")
                };
                assert_eq!(filed.payload.request(&job.key), *expected);
                Ok(())
            })
            .map_err(|refusal| refusal.code)
            .unwrap();
    }

    pub(crate) fn obligation(&self) -> RecoveryTransferWithdrawal {
        self.giving
            .with_giving(|giving, _| {
                let entry = giving.entry(&self.key)?;
                Ok(RecoveryTransferWithdrawal {
                    request_id: self.key.id.clone(),
                    request_sha256: self.key.digest.clone(),
                    expires_at_ms: entry.body.expires_at_ms,
                })
            })
            .map_err(|refusal| refusal.code)
            .unwrap()
    }
}

fn replay_desktop(desktop: Option<HeldApproverKey>) -> Option<DesktopSigner> {
    desktop
        .filter(|key| key.registered)
        .map(|key| DesktopSigner {
            public_key: key.public_key,
            fingerprint: key.fingerprint,
        })
}

pub(crate) fn feature_question(roster: &Value) -> Result<Value, RefusalCode> {
    Signers::from_roster(roster, None)
        .ok_or(RefusalCode::TransferNoReader)?
        .phone_feature_question()
}

pub(crate) async fn check_readers(
    outbound: &OutboundClient,
    roster: &Value,
    desktop: Option<HeldApproverKey>,
) -> Result<Value, RefusalCode> {
    let signers = Signers::from_roster(roster, replay_desktop(desktop))
        .ok_or(RefusalCode::TransferNoReader)?;
    readers(
        outbound,
        &signers,
        tokio::time::Instant::now() + crate::federation::HOME_OP_DEADLINE,
    )
    .await
    .map(|at| serde_json::to_value(at).unwrap())
}
