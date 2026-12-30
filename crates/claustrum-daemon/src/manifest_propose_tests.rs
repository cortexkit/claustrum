use std::sync::Arc;

use credentials_core::EncryptedStore;

const NOW: i64 = 1_794_355_300_123;
pub(crate) const GRANT_MACHINE: &str = "0000000000000000000000000000000a";
pub(crate) const GRANT_FLEET: &str = "0000000000000000000000000000000f";

/// Sign a filed card's record as a paired phone does when the person approves it, then
/// deliver it to this vault.
pub(crate) async fn deliver_approved(store: &Arc<EncryptedStore>, record: &[u8], payload: &[u8]) {
    deliver_approved_at(store, record, payload, NOW as u64).await;
}

pub(crate) async fn deliver_approved_at(
    store: &Arc<EncryptedStore>,
    record: &[u8],
    payload: &[u8],
    now: u64,
) {
    use credentials_core::{
        fleet_record_guard::{
            FleetRecordGuard, FleetReport, KeyBookSnapshot, ReportSink, ResultState,
        },
        store::fleet_records::{DeviceObservation, DeviceSnapshot},
        test_support::fleet_records::sign_filed_grant,
    };

    struct IgnoreReports;
    impl ReportSink for IgnoreReports {
        fn enqueue(&self, _: FleetReport) {}
    }

    let key = p256::ecdsa::SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    let guard = FleetRecordGuard::new(GRANT_MACHINE.into());
    let keys = KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: vec![DeviceObservation {
                device_fingerprint: "1".repeat(32),
                pairing_id: "proposal-fixture".into(),
                approval_key_fingerprint: credentials_core::agent_policy::policy_sha256(
                    public.as_bytes(),
                ),
                approval_public_key: Some(public.as_bytes().to_vec()),
                fleet_records: true,
                fleet_since_ms: 1,
            }],
            own_apps: Vec::new(),
            self_app: None,
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms: now,
    }
    .reconcile(store, &guard)
    .unwrap();
    let signed = sign_filed_grant(record, payload, &key);
    let result = guard
        .deliver(
            store,
            &signed,
            || now,
            std::future::ready(Some(keys)),
            &IgnoreReports,
        )
        .await
        .unwrap();
    assert_eq!(result.state, ResultState::Applied, "{result:?}");
}
