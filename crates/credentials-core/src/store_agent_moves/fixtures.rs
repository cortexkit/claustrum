//! Synthetic App material and requests for the move and rotation tests.

use super::*;

pub const AGENT: &str = "agent_f1f2f3f4f5f6f7f8";
pub const OTHER_AGENT: &str = "agent_f8f7f6f5f4f3f2f1";
pub const APP_ID: u64 = 20;
pub const CUT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const BOX: &str = "fed-computer:11111111111111111111111111111111";

pub fn request(op: Op, cut: &str, extra: Value) -> Request {
    let mut params = json!({"cutId":cut,"refs":[{"ref_kind":"agent","ref":AGENT}]});
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    Request::decode(op.method(), &params).unwrap()
}

pub fn provision(store: &EncryptedStore) {
    let slug = "agent-move";
    store
        .create_github_app_audited(
            super::super::GitHubAppCreation {
                slug,
                agent: AGENT,
                app_id: APP_ID,
                pem: &include_str!("../../tests/fixtures/github_app/test_private_key.pem")
                    .to_owned()
                    .into(),
                client_id: "fixture-client",
                relay: Some(("fixture-slot", &"fixture-webhook".to_owned().into())),
            },
            "test",
        )
        .unwrap();
    let app = store
        .github_app_install_material("github_app:agent-move", AGENT)
        .unwrap();
    store
        .publish_github_app_installation(&app, AGENT, "test")
        .unwrap();
}
