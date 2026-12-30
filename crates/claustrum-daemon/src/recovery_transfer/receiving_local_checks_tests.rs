pub(crate) fn install_local_attempt(
    service: &ReceivingService,
    store: Arc<EncryptedStore>,
    carrier: Carrier,
) -> String {
    let mut fixture = Fixture::new();
    let evidence = Arc::new(PeerEvidence::default());
    fixture.peer = ReceivingPeer::new(
        &evidence,
        store,
        OutboundClient::new(fixture._root.join("connection.json"), None),
    );
    let mut live = fixture.live(1);
    live.attempt.carrier = carrier;
    let id = live.body.request_id.clone();
    assert!(service
        .lock()
        .unwrap_or_else(|_| panic!("receiving state"))
        .install(live, fixture.now, service.boot_id())
        .is_ok());
    id
}

pub(crate) fn with_receiving_locked(service: &ReceivingService, during: impl FnOnce()) {
    let _state = service.lock().unwrap_or_else(|_| panic!("receiving state"));
    during();
}

#[test]
fn local_transfer_retry_timestamp_is_only_for_receiver_busy() {
    use credentials_core::recovery_transfer::RefusalClass;

    let fixture = Fixture::new();
    let mut report = fixture.live(1).attempt.report;
    report.phase = Phase::Failed;
    let retry_at_ms = WALL + 30_000;
    for (code, reason, expected) in [
        (
            RefusalCode::TransferReceiverBusy,
            "transfer_receiver_busy",
            serde_json::json!(retry_at_ms),
        ),
        (
            RefusalCode::TransferApprovalsUnavailable,
            "transfer_approvals_unavailable",
            Value::Null,
        ),
    ] {
        report.failure = Some(Failure::Peer(RefusalBody {
            code,
            class: RefusalClass::Transient,
            retry_at_ms: Some(retry_at_ms),
        }));
        let body = super::super::local::transfer_body(&report);
        assert_eq!(body["state"], "failed");
        assert_eq!(body["reason"], reason);
        assert_eq!(body.get("retry_at_ms"), Some(&expected), "{reason}");
    }
}
