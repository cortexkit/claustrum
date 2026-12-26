use super::*;
use crate::operator_confirmation::{confirmed, refused, StandIn};

const README: &[u8] = include_bytes!("../fixtures/key-replace-done-v1/README.md");
const SET: &str = "key-replace-done-v1";

/// Replace a key that one automation uses, in a key session whose question is answered with
/// `answer`. The `done` event must carry `member` for that one automation.
async fn replacement(answer: Value, outcome: &str, member: &str) -> String {
    let rig = sample_rig(2).await;
    let flow = approve_second(&rig);
    key_session(&rig, SECOND, Some(REFERENCE), SECOND_KEY).await;
    assert_status(&status(&rig, &flow).await, true);
    let stand = StandIn::attach(&rig.admin, Ok(answer), None);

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
    let mut done = json!({"event":"done", "id":SECOND, "identity":{}, "notes":[]});
    done[member] = json!(1);
    let replies = watch.finish(done).await;
    assert!(rig.store.get(SECOND).unwrap().payload.expose() == THIRD_KEY.as_bytes());

    let summaries: Vec<Value> = stand
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|request| serde_json::to_value(request).unwrap()["summary"].clone())
        .collect();
    let [summary] = summaries.as_slice() else {
        panic!("the person is asked once, not {} times", summaries.len());
    };
    let part = |call: &Value| json!({"params":call["params"], "reply":call["reply"]});
    let mut sample = json!({
        "login.start": part(&started),
        "login.watch": {"params":{"session":session}, "replies":replies},
        "login.complete": part(&completed),
        "operator.confirm": {"summary":summary, "outcome":outcome},
    });
    sample.sort_all_objects();
    let bytes = serde_json::to_string_pretty(&sample).unwrap() + "\n";
    assert!(!bytes.contains("sk-synthetic-"));
    bytes
}

#[test]
fn key_replace_done_samples_are_producer_generated_and_pinned() {
    crate::test_support::run_recording(|| async {
        let kept = replacement(confirmed(), "confirmed", "automations_kept").await;
        let nobody = refused(
            subc_protocol::error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
            json!({"reason":"no_presence"}),
        );
        let waiting = replacement(nobody, "unavailable", "automations_waiting").await;
        pin_samples(
            SET,
            &[
                ("README.md", README),
                ("confirmed-replacement.json", kept.as_bytes()),
                ("unavailable-replacement.json", waiting.as_bytes()),
            ],
        );
    });
}
