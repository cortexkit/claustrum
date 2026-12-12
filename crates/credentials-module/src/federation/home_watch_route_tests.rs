mod manifest_watch_routes {
    use super::*;
    use federation_fixture_support::{wait_for_signal, SharedCallosumStandIn, TARGET_MODULE};
    use tokio::sync::Notify;

    type Rig = (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        Arc<RouteEpochs>,
        Egress,
    );

    fn hold_checks(home: &federation::HomeVault) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (started, released) = (entered.clone(), release.clone());
        let gate: federation::ingress::IssueAuditGate = Arc::new(move || {
            let (started, released) = (started.clone(), released.clone());
            Box::pin(async move {
                started.notify_one();
                released.notified().await;
            })
        });
        assert!(home.manifest_watches.before_checks.set(gate).is_ok());
        (entered, release)
    }

    async fn lifecycle(rig: &Rig, ty: FrameType, channel: u16, corr: u64) {
        let method = federation::ingress::OP_MANIFEST_WATCH;
        let (surface, admin, routes, egress) = rig;
        let request = Frame::build_with_version(
            PROTOCOL_VERSION,
            ty,
            Flags::new(false, Priority::Interactive, false),
            channel,
            if channel == 0 { 0 } else { 1 },
            corr,
            if ty == FrameType::Request {
                serde_json::to_vec(&json!({"method":method,"params":{}})).unwrap()
            } else if ty == FrameType::Push {
                serde_json::to_vec(&subc_protocol::session::ModuleControlCommand::Draining {
                    reason: subc_protocol::RouteCloseReason::Reload,
                    deadline_ms: 1000,
                })
                .unwrap()
            } else {
                Vec::new()
            },
        )
        .unwrap();
        handle_frame(request, egress, surface, admin, routes)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn manifest_watch_pending_cancel_replies_once_and_route_goodbye_is_silent() {
        for ty in [FrameType::Cancel, FrameType::Goodbye] {
            let (surface, admin, store, routes) = granted_scoped_rig(216, "callosum");
            set_member_mapping(&store, true);
            bind_reserved_route(
                &surface,
                &admin,
                &routes,
                119,
                1,
                "callosum",
                MEMBER_HARNESS,
            )
            .await;
            let (control, _control) = mpsc::channel(8);
            let (route, mut rx) = mpsc::channel(8);
            let rig = (surface, admin, routes, Egress { control, route });
            let (entered, release) = hold_checks(rig.1.home());
            lifecycle(&rig, FrameType::Request, 119, 41).await;
            // This assertion runs before the spawned open can be polled.
            assert_eq!(rig.1.home().manifest_watches.entry_count(), 1);
            entered.notified().await;
            lifecycle(&rig, ty, 119, 41).await;
            assert_eq!(rig.1.home().manifest_watches.entry_count(), 0);
            if ty == FrameType::Cancel {
                lifecycle(&rig, FrameType::Cancel, 119, 41).await;
                let terminal = wait_for_signal(rx.recv()).await.expect("CANCEL terminal");
                assert_cancelled_watch(&terminal, 119, 1, 41);
            }
            release.notify_one();
            rig.1.home().manifest_watches.completed.notified().await;
            assert_eq!(rig.1.home().manifest_watches.entry_count(), 0);
            drop(rig);
            assert!(wait_for_signal(rx.recv()).await.is_none());
        }
    }

    #[tokio::test]
    async fn manifest_watch_live_cancel_replies_once_and_leaves_a_claimed_drain_alone() {
        use credentials_core::federation::{MemberGrantOperation, MemberGrantSelector};
        use std::{future::{poll_fn, Future}, task::Poll};

        let (surface, admin, store, routes) = granted_scoped_rig(218, "callosum");
        let root = federation_fixture_support::temp_root("manifest-watch-route-cancel");
        let stand = SharedCallosumStandIn::start(&root).await;
        let pairing = "manifest-watch-pair";
        stand.set_pairing(MEMBER_HARNESS, Some(pairing));
        assert!(admin.home().attach_outbound(federation::OutboundClient::for_daemon(
            stand.connection_file(), TARGET_MODULE, Some("manifest-watch-route-cancel"),
        )));
        set_member_mapping(&store, true);
        store.set_federation_self_member_audited(
            "fed-computer:22222222222222222222222222222222", AuditCtx::admin(AuditOp::FederationSelfSet),
        ).unwrap();
        store.set_secret_home_audited(Some("self"), AuditCtx::admin(AuditOp::SecretHomeSet)).unwrap();
        store.create_member_grant_audited(MEMBER_HARNESS, MemberGrantOperation::SecretUse,
            &MemberGrantSelector::None, pairing).unwrap();
        bind_reserved_route(&surface, &admin, &routes, 119, 1, "callosum", MEMBER_HARNESS).await;

        let (control, _rx) = mpsc::channel(8);
        let (route, mut rx) = mpsc::channel(1);
        let rig = (surface, admin, routes, Egress { control, route });
        let hub = &rig.1.home().manifest_watches;
        lifecycle(&rig, FrameType::Request, 119, 41).await;
        wait_for_signal(hub.completed.notified()).await;
        assert_eq!(rx.try_recv().unwrap().header.ty, FrameType::StreamData);
        lifecycle(&rig, FrameType::Cancel, 119, 41).await;
        lifecycle(&rig, FrameType::Cancel, 119, 41).await;
        let terminal = wait_for_signal(rx.recv()).await.expect("CANCEL terminal");
        assert_cancelled_watch(&terminal, 119, 1, 41);

        lifecycle(&rig, FrameType::Request, 119, 42).await;
        wait_for_signal(hub.completed.notified()).await;
        {
            let mut drain = std::pin::pin!(hub.finish_all());
            // The first notice fills the queue while drain claims the stream.
            poll_fn(|cx| {
                assert!(drain.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
            assert_eq!(hub.entry_count(), 0);
            lifecycle(&rig, FrameType::Cancel, 119, 42).await;
            let notice = rx.try_recv().expect("initial notice");
            assert_eq!((notice.header.ty, notice.header.corr), (FrameType::StreamData, 42));
            wait_for_signal(drain).await.unwrap();
        }
        let end = rx.try_recv().expect("drain terminal");
        assert_eq!((end.header.ty, end.header.channel, end.header.epoch, end.header.corr),
            (FrameType::StreamEnd, 119, 1, 42));
        drop(rig);
        assert!(wait_for_signal(rx.recv()).await.is_none());
    }

    #[tokio::test]
    async fn manifest_watch_pending_drain_and_goodbye_are_transient() {
        for ty in [FrameType::Push, FrameType::Goodbye] {
            let (surface, admin, store, routes) = granted_scoped_rig(217, "callosum");
            set_member_mapping(&store, true);
            bind_reserved_route(
                &surface,
                &admin,
                &routes,
                120,
                1,
                "callosum",
                MEMBER_HARNESS,
            )
            .await;
            let (control, _control) = mpsc::channel(8);
            let (route, mut rx) = mpsc::channel(8);
            let rig = (surface, admin, routes, Egress { control, route });
            let (entered, release) = hold_checks(rig.1.home());
            lifecycle(&rig, FrameType::Request, 120, 42).await;
            entered.notified().await;
            lifecycle(&rig, ty, 0, 0).await;
            release.notify_one();
            rig.1.home().manifest_watches.completed.notified().await;
            let answer = rx.try_recv().expect("draining open refusal");
            assert_eq!(answer.header.ty, FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap(),
                json!({"code":"home_unavailable","message":"home unavailable","detail":{"class":"transient"}})
            );
            assert_eq!(rig.1.home().manifest_watches.entry_count(), 0);
            if ty == FrameType::Push {
                lifecycle(&rig, FrameType::Request, 120, 43).await;
                rig.1.home().manifest_watches.completed.notified().await;
                let answer = rx.try_recv().expect("new open after drain");
                assert_eq!(body_code(&answer), "home_unavailable");
            }
        }
    }

    fn body_code(answer: &Frame) -> String {
        assert_eq!(answer.header.ty, FrameType::Error);
        serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}
