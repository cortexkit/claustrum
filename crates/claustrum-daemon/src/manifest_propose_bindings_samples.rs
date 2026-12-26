//! The recorded replies that Service Connections builds its reader from.

use std::{fs, path::Path};

use super::*;

/// Record real replies, with each random id replaced by a counter that keeps the order in
/// which the ids first appear.
#[derive(Default)]
struct Recorder {
    cases: Vec<Value>,
    ids: Vec<(String, String)>,
}

impl Recorder {
    async fn call(&mut self, rig: &Rig, case: &str, params: Value) {
        self.call_as(rig, case, "reserved:plexus", plexus(), params)
            .await;
    }

    async fn call_as(
        &mut self,
        rig: &Rig,
        case: &str,
        who: &str,
        caller: RouteCaller,
        params: Value,
    ) {
        let (kind, mut body) = rig.call_as(caller, OP, params.clone()).await;
        if let Some(result) = body.get_mut("result").and_then(Value::as_object_mut) {
            for (field, width) in [("proposal_id", 26), ("grant_id", 32)] {
                if let Some(id) = result.get_mut(field) {
                    *id = json!(self.fixed(field, id.as_str().unwrap(), width));
                }
            }
        }
        let cards: Vec<_> = rig
            .open_cards()
            .into_iter()
            .map(|(id, repos)| json!({"card_id":id, "repos":repos}))
            .collect();
        self.cases.push(json!({
            "case":case,
            "caller":who,
            "request":{"method":OP, "params":params},
            "frame":match kind {
                FrameType::Response => "Response",
                FrameType::Error => "Error",
                other => panic!("unexpected frame {other:?}"),
            },
            "body":body,
            "open_cards_after":cards,
        }));
    }

    fn fixed(&mut self, field: &str, id: &str, width: usize) -> String {
        if let Some((_, fixed)) = self.ids.iter().find(|(seen, _)| seen == id) {
            return fixed.clone();
        }
        let count = self
            .ids
            .iter()
            .filter(|(_, fixed)| fixed.len() == width)
            .count()
            + 1;
        let fixed = format!("{count:0width$}");
        assert!(!id.is_empty(), "{field}");
        self.ids.push((id.into(), fixed.clone()));
        fixed
    }
}

#[tokio::test]
async fn manifest_propose_bindings_pins_producer_samples() {
    let mut record = Recorder::default();

    let rig = Rig::new().await;
    record
        .call(&rig, "empty-list-without-a-card", params(ONE, &[]))
        .await;
    let two = params(ONE, &["Example-Org/Alpha", BETA]);
    record.call(&rig, "several-pending", two.clone()).await;
    record
        .call(&rig, "same-list-again-keeps-the-card", two)
        .await;
    let three = params(ONE, &["Example-Org/Alpha", BETA, GAMMA]);
    record
        .call(&rig, "changed-list-replaces-the-card", three.clone())
        .await;
    rig.settle("card-2", "answered", Some("allow"));
    rig.pass().await;
    rig.github.change(ONE, |app| {
        app.repos.push(("example-org/delta".into(), false))
    });
    let four = ["Example-Org/Alpha", BETA, GAMMA, "example-org/delta"];
    record
        .call(
            &rig,
            "answered-card-waits-for-its-record",
            params(ONE, &four),
        )
        .await;
    record
        .call(&rig, "answered-card-and-an-empty-list", params(ONE, &[]))
        .await;
    rig.deliver("card-2").await;
    record
        .call(
            &rig,
            "record-arrived-and-the-rest-is-asked",
            params(ONE, &four),
        )
        .await;
    record
        .call(&rig, "empty-list-takes-the-card-back", params(ONE, &[]))
        .await;

    let rig = Rig::new().await;
    for (repo, archived) in [
        ("bound", false),
        ("declined", false),
        ("old", true),
        ("shared", false),
    ] {
        rig.github.change(ONE, |app| {
            app.repos.push((format!("example-org/{repo}"), archived))
        });
    }
    rig.github.change(TWO, |app| {
        app.repos.push(("example-org/shared".into(), false))
    });
    rig.look(ONE, &["example-org/bound"]).await;
    rig.settle("card-1", "answered", Some("allow"));
    rig.deliver("card-1").await;
    rig.look(ONE, &["example-org/declined"]).await;
    rig.settle("card-2", "answered", Some("decline"));
    rig.look(TWO, &[GAMMA]).await;
    rig.settle("card-3", "answered", Some("allow"));
    rig.deliver("card-3").await;
    rig.look(TWO, &["example-org/shared"]).await;
    rig.pass().await;
    let mix = [
        BETA,
        "example-org/bound",
        "example-org/declined",
        "example-org/unknown",
        "example-org/old",
        GAMMA,
        "example-org/shared",
    ];
    record
        .call(&rig, "every-repository-status", params(ONE, &mix))
        .await;
    record
        .call(&rig, "nothing-left-to-ask", params(ONE, &mix[1..]))
        .await;

    let rig = Rig::new().await;
    rig.approvals.lock().unwrap().lose_replies = true;
    record
        .call(
            &rig,
            "approvals-has-not-taken-the-card",
            params(ONE, &[ALPHA]),
        )
        .await;

    // No GitHub account has a dot in its name, so this refusal stays true when permission
    // cards learn to name more accounts.
    let rig = Rig::new().await;
    rig.github.change(ONE, |app| {
        app.repos.push(("example.org/tools".into(), false))
    });
    record
        .call(
            &rig,
            "repository-that-cards-cannot-name",
            params(ONE, &[ALPHA, "example.org/tools", BETA]),
        )
        .await;

    record_refusals(&mut record).await;
    pin(&record.cases);
}

/// The replies for a list that doesn't fit on one card.
#[tokio::test]
async fn manifest_propose_bindings_1000_pins_producer_samples() {
    let mut record = Recorder::default();
    let rig = Rig::new().await;
    let names: Vec<String> = (1..=66)
        .map(|n| format!("example-org/repo-{n:02}"))
        .collect();
    rig.install(&names);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    record
        .call(&rig, "more-than-64-names", params(ONE, &names))
        .await;
    rig.settle("card-1", "answered", Some("decline"));
    rig.pass().await;
    record
        .call(&rig, "the-rest-after-the-first-64", params(ONE, &names))
        .await;

    let replies = &record.cases;
    assert_eq!(
        replies[0]["open_cards_after"],
        json!([{"card_id":"card-1", "repos":names[..64]}])
    );
    assert_eq!(
        replies[1]["open_cards_after"],
        json!([{"card_id":"card-2", "repos":names[64..]}])
    );
    crate::phone_sample_pin::pin(
        "manifest-propose-bindings-1000-v1",
        "CK_EMIT_SECRET_VECTORS",
        &json!(replies),
    );
}

async fn record_refusals(record: &mut Recorder) {
    let one = params(ONE, &[ALPHA]);
    let rig = Rig::new().await;
    record
        .call_as(
            &rig,
            "refused-another-caller",
            "reserved:aft",
            reserved("aft"),
            json!({}),
        )
        .await;
    let twice = params(ONE, &[ALPHA, "Example-Org/Alpha"]);
    record.call(&rig, "refused-invalid-params", twice).await;

    let holder = "UPDATE credentials SET github_app_agent = NULL, github_app_created_at_ms = NULL
                  WHERE github_app_id = '20418'";
    let fleet = "DELETE FROM settings WHERE name = 'fleet.current'";
    for (case, sql) in [
        ("refused-holder-not-bound", holder),
        ("refused-fleet-unnamed", fleet),
    ] {
        let rig = Rig::new().await;
        rig.execute(sql);
        record.call(&rig, case, one.clone()).await;
    }

    let rig = Rig::new().await;
    rig.answer("agent.github_identity", |_| {
        Reply::Ok(json!({
            "github_identity":null, "agent_generation":1, "generation":1,
            "incarnation":"example", "projectId":null,
        }))
    });
    record
        .call(&rig, "refused-identity-mismatch", one.clone())
        .await;
    rig.answer("agent.github_identity", |_| {
        Reply::RouteRefusal("busy".into())
    });
    record
        .call(&rig, "refused-identity-unavailable", one.clone())
        .await;

    type Change = fn(&Github);
    let changes: [(&str, Change); 5] = [
        ("refused-github-unavailable", |github| {
            *github.down.lock().unwrap() = true;
        }),
        ("refused-not-installed", |github| {
            github.installations.lock().unwrap().remove(&ONE.app_id);
        }),
        ("refused-installation-unusable", |github| {
            github.change(ONE, |app| app.suspended = true);
        }),
        ("refused-installation-too-large", |github| {
            github.change(ONE, |app| {
                app.repos = (0..1_001)
                    .map(|n| (format!("example-org/repo-{n}"), false))
                    .collect();
            });
        }),
        ("refused-installation-permissions-invalid", |github| {
            github.change(ONE, |app| app.permissions = json!({}));
        }),
    ];
    for (case, change) in changes {
        let rig = Rig::new().await;
        rig.look(ONE, &[BETA]).await;
        change(&rig.github);
        record.call(&rig, case, one.clone()).await;
    }
}

fn pin(cases: &[Value]) {
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/manifest-propose-bindings-v1");
    let file = "samples.json";
    let bytes = fs::read(dir.join(file)).unwrap();
    let sums = format!(
        "{}  {file}\n",
        credentials_core::agent_policy::policy_sha256(&bytes)
    );
    assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    let pinned: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    let active: Vec<Value> = pinned
        .into_iter()
        .filter(|case| {
            !matches!(
                case["case"].as_str(),
                Some("refused-not-found-in-policy-mode" | "refused-store-error")
            )
        })
        .collect();
    assert_eq!(cases, active);
}
