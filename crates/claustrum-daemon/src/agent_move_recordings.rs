use super::*;

#[tokio::test]
async fn agent_move_recorded_cut_replies_distinguish_absence_lag_and_terminal_failures() {
    let door = OfflineDoor::default();
    let base = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/engram-session-door-v1.2");
    for (name, expected) in [
        ("read-cut-import-pending", Some(RefusalCode::CutNotReady)),
        ("read-cut-item-missing", None),
        (
            "read-cut-digest-mismatch",
            Some(RefusalCode::DigestMismatch),
        ),
        (
            "read-cut-takeover-closed",
            Some(RefusalCode::ParticipantFailed),
        ),
        (
            "read-cut-closed-released",
            Some(RefusalCode::ParticipantFailed),
        ),
        (
            "read-cut-closed-aborted",
            Some(RefusalCode::ParticipantFailed),
        ),
        (
            "read-cut-closed-source-aborted",
            Some(RefusalCode::ParticipantFailed),
        ),
        // The door does not know this cut yet; a closed cut has its own code.
        ("read-cut-not-published", Some(RefusalCode::CutNotReady)),
        (
            "read-cut-range-not-local",
            Some(RefusalCode::ParticipantFailed),
        ),
        ("read-cut-page", Some(RefusalCode::DigestMismatch)),
        ("session-read-restore", None),
    ] {
        let fixture: Value =
            serde_json::from_slice(&std::fs::read(base.join(format!("{name}.json"))).unwrap())
                .unwrap();
        // OutboundClient unwraps successful Response bodies but keeps the Error body.
        let reply = &fixture["reply"];
        let response = match reply.get("result") {
            Some(body) => Ok(body.clone()),
            None => Err(door_refusal(reply.clone())),
        };
        door.override_read(fixtures::AGENT, response);
        let result = door::download(&door, RESTORE, fixtures::CUT, fixtures::AGENT)
            .await
            .map_err(door::ReadFailure::import_refusal);
        match (result, expected) {
            (Err(error), Some(code)) => assert_eq!(error.code, code, "{name}"),
            (Ok(None), None) => assert_eq!(name, "read-cut-item-missing"),
            (Ok(Some(item)), None) => {
                assert_eq!(name, "session-read-restore");
                assert_eq!(item.bytes.as_slice(), b"archived conversation\n");
            }
            _ => panic!("unexpected cut read outcome for {name}"),
        }
    }
}
