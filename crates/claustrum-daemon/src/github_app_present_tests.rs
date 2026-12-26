use super::*;
use crate::github_app_present::OP;
use credentials_core::store::{
    agent_moves::fixtures::{AGENT, OTHER_AGENT},
    GitHubAppCreation,
};

fn create_app(rig: &Rig, slug: &str, agent: &str) {
    rig.store
        .create_github_app_audited(
            GitHubAppCreation {
                slug,
                agent,
                app_id: 20,
                pem: &include_str!(
                    "../../credentials-core/tests/fixtures/github_app/test_private_key.pem"
                )
                .to_owned()
                .into(),
                client_id: "synthetic-client",
                relay: None,
            },
            "test",
        )
        .unwrap();
}

fn publish_app(rig: &Rig, slug: &str, agent: &str) {
    let app = rig
        .store
        .github_app_install_material(&format!("github_app:{slug}"), agent)
        .unwrap();
    rig.store
        .publish_github_app_installation(&app, agent, "test")
        .unwrap();
}

async fn sample(rig: &mut Rig, name: &str, module: &str, params: Value, result: Value) -> Value {
    rig.request(caller(module), OP, params.clone(), 1, 1).await;
    let frame = rig.rx.recv().await.unwrap();
    assert_eq!(frame.header.ty, FrameType::Response);
    let response = body(&frame);
    assert_eq!(response, json!({"result":result}), "{name}");
    json!({"case":name,"caller":format!("reserved:{module}"),"request":{"method":OP,"params":params},"response":response})
}

#[tokio::test]
async fn github_app_present_pins_producer_samples() {
    let mut rig = Rig::new();
    let params = json!({"app_id":"20"});
    let missing = json!({"present":false});
    let hidden = json!({"error":{"code":"not_found","class":"permanent"}});
    let mut samples = vec![
        sample(
            &mut rig,
            "absent",
            "plexus",
            params.clone(),
            missing.clone(),
        )
        .await,
    ];
    create_app(&rig, "first", AGENT);
    samples.push(
        sample(
            &mut rig,
            "install-pending",
            "plexus",
            params.clone(),
            missing.clone(),
        )
        .await,
    );
    publish_app(&rig, "first", AGENT);
    samples.push(
        sample(
            &mut rig,
            "present",
            "plexus",
            params.clone(),
            json!({"present":true}),
        )
        .await,
    );
    samples.push(
        sample(
            &mut rig,
            "caller-refused",
            "aft",
            params.clone(),
            hidden.clone(),
        )
        .await,
    );
    samples.push(
        sample(
            &mut rig,
            "malformed-but-caller-refused",
            "aft",
            json!({}),
            hidden,
        )
        .await,
    );
    create_app(&rig, "second", OTHER_AGENT);
    publish_app(&rig, "second", OTHER_AGENT);
    samples.push(
        sample(
            &mut rig,
            "ambiguous",
            "plexus",
            params.clone(),
            missing.clone(),
        )
        .await,
    );
    rig.sql(
        "UPDATE credentials SET state = 'needs_reauth' WHERE credential_id = 'github_app:first';",
    );
    rig.sql("UPDATE credentials SET github_app_created_at_ms = NULL, github_app_agent = NULL WHERE credential_id = 'github_app:second';");
    samples.push(
        sample(
            &mut rig,
            "inactive-or-unattested",
            "plexus",
            params,
            missing,
        )
        .await,
    );
    pin_samples(&samples);
}

#[tokio::test]
async fn github_app_present_requires_a_canonical_decimal_id_after_admission() {
    let mut rig = Rig::new();
    for params in [
        json!({}),
        json!(["20"]),
        json!({"app_id":20}),
        json!({"app_id":"020"}),
        json!({"app_id":"0"}),
        json!({"app_id":"20","extra":false}),
    ] {
        rig.request(caller("plexus"), OP, params, 1, 1).await;
        let frame = rig.rx.recv().await.unwrap();
        assert_eq!(frame.header.ty, FrameType::Error);
        assert_eq!(body(&frame)["code"], "invalid_params");
    }
}

fn pin_samples(samples: &[Value]) {
    use std::{fs, path::Path};
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/github-app-present-v1");
    let bytes = format!("{}\n", serde_json::to_string_pretty(samples).unwrap());
    let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let sums = format!("{digest}  samples.json\n");
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        fs::write(dir.join("samples.json"), bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(fs::read_to_string(dir.join("samples.json")).unwrap(), bytes);
        assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    }
}
