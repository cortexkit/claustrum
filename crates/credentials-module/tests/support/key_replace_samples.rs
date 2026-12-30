use super::*;
use crate::operator_confirmation::{refused, StandIn};

const README: &[u8] = include_bytes!("../fixtures/key-replace-kept-v1/README.md");
const SET: &str = "key-replace-kept-v1";

async fn replacement() -> String {
    let rig = sample_rig(2).await;
    let flow = approve_second(&rig);
    key_session(&rig, SECOND, Some(REFERENCE), SECOND_KEY).await;
    assert_status(&status(&rig, &flow).await, true);
    let nobody = refused(
        subc_protocol::error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
        json!({"reason":"no_presence"}),
    );
    let stand = StandIn::attach(&rig.admin, Ok(nobody), None);

    let params = json!({"provider":PROVIDER, "id":SECOND, "replace":true});
    let started = capture(&rig, "login.start", params).await;
    let start = &started["reply"]["body"]["result"];
    assert_eq!(
        start["mode"], "key",
        "login.start code: {}",
        start["error"]["code"]
    );
    let session = id(start).to_owned();
    let watch = CapturedWatch::start(&rig, &session).await;
    let mut completed = capture(
        &rig,
        "login.complete",
        json!({"session":session, "key":THIRD_KEY}),
    )
    .await;
    assert_eq!(completed["reply"]["body"]["result"], json!({}));
    completed["params"]["key"] = json!("<api-key>");
    let done =
        json!({"event":"done", "id":SECOND, "identity":{}, "notes":[], "automations_kept":1});
    let replies = watch.finish(done).await;
    assert!(rig.store.get(SECOND).unwrap().payload.expose() == THIRD_KEY.as_bytes());

    assert!(stand.requests.lock().unwrap().is_empty());
    assert_status(&status(&rig, &flow).await, true);
    let part = |call: &Value| json!({"params":call["params"], "reply":call["reply"]});
    let mut sample = json!({
        "login.start": part(&started),
        "login.watch": {"params":{"session":session}, "replies":replies},
        "login.complete": part(&completed),
    });
    sample.sort_all_objects();
    let bytes = serde_json::to_string_pretty(&sample).unwrap() + "\n";
    assert!(!bytes.contains("sk-synthetic-"));
    bytes
}

#[test]
fn key_replace_kept_samples_are_producer_generated_and_pinned() {
    crate::test_support::run_recording(|| async {
        let kept = replacement().await;
        // The daemon's admin route test supplies the other recording in this set.
        let admin = fs::read(
            Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-module"
            ))
            .join("tests/fixtures")
            .join(SET)
            .join("admin-replacement.json"),
        )
        .unwrap();
        pin_samples(
            SET,
            &[
                ("README.md", README),
                ("admin-replacement.json", &admin),
                ("login-replacement.json", kept.as_bytes()),
            ],
        );
    });
}

#[test]
fn key_replace_done_legacy_samples_remain_readable() {
    let kept: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/key-replace-done-v1/confirmed-replacement.json"
    ))
    .unwrap();
    let waiting: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/key-replace-done-v1/unavailable-replacement.json"
    ))
    .unwrap();
    for (sample, member) in [(kept, "automations_kept"), (waiting, "automations_waiting")] {
        let replies = sample["login.watch"]["replies"].as_array().unwrap();
        let done = replies
            .iter()
            .map(|reply| &reply["body"])
            .find(|body| body["event"] == "done")
            .unwrap();
        assert_eq!(done[member], 1);
    }
}
