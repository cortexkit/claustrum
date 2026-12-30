use super::*;
use crate::managed_restore::STEP;
use subc_protocol::Principal;

/// Only a local program without a scope may hand the vault a step. A module, a Fonso or a
/// paired computer gets the same answer as for an operation that doesn't exist.
#[tokio::test]
async fn a_restore_step_is_taken_only_from_a_direct_local_route() {
    let (surface, admin, _store) = deposit_cookie_rig(209);
    let ask = |principal: Principal, harness: &'static str, params: serde_json::Value| {
        let (surface, admin) = (&surface, &admin);
        async move {
            admin.record_bind_at(51, 1, principal.clone(), harness);
            let (writer, mut replies) = mpsc::channel(2);
            let request = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                51,
                1,
                1,
                serde_json::to_vec(&json!({"method":STEP,"params":params})).unwrap(),
            )
            .unwrap();
            let caller = federation::RouteCaller::Principal(
                federation::ingress::ScopedCaller::hand_only(Some(principal)),
            );
            dispatch_route_request(request, &writer, surface, admin, caller)
                .await
                .unwrap();
            let reply = replies.try_recv().unwrap();
            serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()
        }
    };
    let step = json!({"run":"synthetic-run","folder":"/synthetic/prepared","check":true});
    for (principal, harness) in [
        (reserved("basal"), ""),
        (reserved("engram"), ""),
        (Principal::Direct, "fed-computer:00000000000000000000000000000001"),
    ] {
        assert_eq!(ask(principal, harness, step.clone()).await, uniform_not_found());
    }
    // This test vault has no service that could confirm the run.
    let refused = ask(Principal::Direct, "", step).await;
    assert_eq!(refused["result"]["result"], "refused");
    assert_eq!(refused["result"]["code"], "run_unknown");
    let refused = ask(Principal::Direct, "", json!({"run":"synthetic-run"})).await;
    assert_eq!(refused["result"]["error"]["code"], "invalid_params");
}
