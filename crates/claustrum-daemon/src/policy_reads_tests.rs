use super::*;
use std::time::Duration;
use tokio::sync::oneshot;

#[path = "policy_token_tests.rs"]
mod policy_token_tests;

struct Ingress {
    egress: crate::Egress,
    routes: Arc<crate::RouteEpochs>,
    _control: mpsc::Receiver<Frame>,
}

impl Ingress {
    fn new(rig: &Rig) -> Self {
        let (control, rx) = mpsc::channel(8);
        Self {
            egress: crate::Egress {
                control,
                route: rig.tx.clone(),
            },
            routes: Arc::default(),
            _control: rx,
        }
    }

    fn bind(&self, rig: &Rig, channel: u16, module: &str) {
        self.routes.install(channel, 3);
        rig.admin.record_bind_at(
            channel,
            3,
            Principal::Reserved {
                module_id: module.into(),
            },
            "",
        );
    }

    async fn dispatch(&self, rig: &Rig, frame: Frame) {
        assert!(
            crate::handle_frame(frame, &self.egress, &rig.surface, &rig.admin, &self.routes)
                .await
                .unwrap()
        );
    }

    async fn stop(&self, rig: &Rig, ty: FrameType, channel: u16, corr: u64) {
        self.dispatch(
            rig,
            Frame::build_with_version(
                PROTOCOL_VERSION,
                ty,
                Flags::new(false, Priority::Interactive, false),
                channel,
                3,
                corr,
                vec![],
            )
            .unwrap(),
        )
        .await;
    }
}

fn use_remote_home(rig: &Rig) {
    rig.store
        .set_secret_home_audited(Some(OTHER), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
}

async fn frame(rig: &mut Rig) -> Frame {
    tokio::time::timeout(Duration::from_secs(5), rig.rx.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn bot_grants_reads_admit_only_plexus_and_serve_only_where_bots_are_kept() {
    let mut rig = Rig::new();
    let ingress = Ingress::new(&rig);
    let empty = json!({"mode":"grants", "generation":1, "bindings":[]});
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        empty
    );

    ingress.bind(&rig, 1, "aft");
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 11))
        .await;
    let refused = frame(&mut rig).await;
    assert_eq!(
        (refused.header.ty, refused.header.corr),
        (FrameType::Response, 11)
    );
    assert_eq!(body(&refused), crate::uniform_not_found());
    for module in ["aft", "other"] {
        assert_eq!(
            rig.call(module, OP_BOT_GRANTS_ACTIVE, json!({"invalid":true}))
                .await,
            refusal("not_found", "permanent")
        );
    }
    ingress.bind(&rig, 1, "plexus");
    ingress
        .dispatch(
            &rig,
            request(OP_BOT_GRANTS_WATCH, json!({"invalid":true}), 1, 12),
        )
        .await;
    let invalid = frame(&mut rig).await;
    assert_eq!(
        (invalid.header.ty, invalid.header.corr),
        (FrameType::Error, 12)
    );
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 13))
        .await;
    let notice = rig.notice(1, 13, 1).await;
    assert_eq!(notice["mode"], "grants");
    assert_eq!(notice["generation"], 1);
    ingress.stop(&rig, FrameType::Cancel, 1, 13).await;
    crate::assert_cancelled_watch(&frame(&mut rig).await, 1, 3, 13);

    use_remote_home(&rig);
    for ready_self in [false, true] {
        if ready_self {
            rig.self_member();
        }
        assert_eq!(
            rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
            refusal("not_found", "permanent")
        );
        ingress
            .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 14))
            .await;
        let refused = frame(&mut rig).await;
        assert_eq!(
            (refused.header.ty, refused.header.corr),
            (FrameType::Response, 14)
        );
        assert_eq!(body(&refused), crate::uniform_not_found());
    }
    // After the switch to fleet permissions the old setting names no home any more.
    rig.sql("UPDATE secret_permission_state SET mode = 'fleet' WHERE singleton = 1");
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        empty
    );
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 15))
        .await;
    assert_eq!(rig.notice(1, 15, 1).await["generation"], 1);
    ingress.stop(&rig, FrameType::Cancel, 1, 15).await;
    crate::assert_cancelled_watch(&frame(&mut rig).await, 1, 3, 15);
    rig.sql("UPDATE secret_permission_state SET mode = 'forwarded' WHERE singleton = 1");
    rig.store
        .set_secret_home_audited(Some(SELF), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        empty
    );
}
