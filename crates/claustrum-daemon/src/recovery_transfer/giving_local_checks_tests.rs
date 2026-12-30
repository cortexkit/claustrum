#[test]
fn local_transfer_giving_reports_release_as_approved_at_expiry() {
    let fixture = Fixture::new();
    let mut giving = Giving::new(fixture.process.clone());
    let now = fixture.at(0, 0);
    let released = fixture.start(1, 1, 0, 60_000);
    let unreleased = fixture.start(2, 2, 0, 60_000);
    let (released, _) = reserved(fixture.mutate(&mut giving, &released, 0, 0));
    let (unreleased, _) = reserved(fixture.mutate(&mut giving, &unreleased, 0, 0));
    approve(&mut giving, &released, now);
    approve(&mut giving, &unreleased, now);
    assert!(matches!(
        accept(giving.mark_released(&released, "card-id", now, WALL + 60_000, || Ok(now))),
        Release::Sealed
    ));

    let reports = giving.reports(fixture.at(60_000, 60_000));
    assert_eq!(reports.len(), 2);
    let state = |key: &RequestKey| {
        reports
            .iter()
            .find(|report| report.request_id == key.id)
            .unwrap()
            .state
    };
    assert!(
        state(&released) == ReceiptState::Approved,
        "a released seal was reported as no longer approved"
    );
    assert!(
        state(&unreleased) == ReceiptState::Expired,
        "the unreleased request should have expired"
    );
}
