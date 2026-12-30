mod scoped_watch {
    use super::*;
    use credentials_core::store::{SetCategoryMode, SetProvidersMode};
    use std::time::Duration;
    use subc_protocol::{AdmissionClass, FLAG_SUBSCRIPTION};
    include!("list_scoped_vectors_tests.rs");
    include!("../../credentials-module/tests/support/charge_basis_scoped_samples.rs");
    mod catalog_trust_samples {
        use super::*;
        include!("../../credentials-module/tests/support/catalog_trust_samples.rs");
    }
    mod allowance_samples {
        use super::*;
        include!("../../credentials-module/tests/support/charge_allowance_scoped_samples.rs");
    }

    mod same_key_samples {
        use super::*;
        use base64::Engine as _;
        use credentials_core::federation::{RemoteHomeState, RemoteWatchApplyMode, RemoteWatchRow};
        use credentials_core::store::{SyncApplyOutcome, SyncReadContext, SyncRestoreOutcome, SyncWriteTarget};
        use std::collections::BTreeMap;

        const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const KEY: &str = "apikey:sample-shared";
        const LOCAL: &str = "apikey:sample-local";
        const CONFLICT: &str = "apikey:sample-conflict";
        const LOGIN: &str = "oauth:anthropic:sample-home";
        const MATERIAL: &str = "sample-only-not-a-credential";
        const STREAM: &str = "same-key-fixture-stream";

        fn db(rig: &Rig) -> rusqlite::Connection {
            rusqlite::Connection::open(&rig.db_path).unwrap()
        }

        fn key_record(variant: &str) -> VaultRecord {
            VaultRecord::new_static(
                CredentialKind::ApiKey,
                "fixture",
                format!("{MATERIAL}-{variant}").into_bytes(),
                None,
            )
        }

        fn empty_sync_rig() -> Rig {
            let rig = Rig::new();
            for id in ["apikey:active", "apikey:dead"] {
                rig.store.remove_audited(id, AuditCtx::admin(AuditOp::Remove)).unwrap();
            }
            rig
        }

        fn pair(rig: &Rig, member: &str) {
            rig.store
                .set_federation_self_member_audited(
                    &format!("fed-computer:{member}"),
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .unwrap();
            rig.store.set_login_sharing_audited(true, "fixture").unwrap();
            rig.store.record_secrets_sync(true).unwrap();
            rig.store
                .set_federation_member_mapping_audited(
                    true,
                    AuditCtx::admin(AuditOp::FederationGateSet),
                )
                .unwrap();
            let startup = rig.store.sync_recovery_token(false).unwrap().expect("startup recovery check");
            // Neither newly created vault has an earlier list waiting in the hub.
            assert_eq!(rig.store.check_sync_restore(member, Some(&startup), &[], || true).unwrap(),
                SyncRestoreOutcome::Current);
        }

        // The stores use their normal write and apply transactions. The test passes
        // the list directly instead of sending and authenticating a hub envelope.
        #[track_caller]
        fn exchange(sender: &Rig, sender_id: &str, recipient: &Rig, recipient_id: &str) {
            assert!(sender.store.sync_transport_ready(sender_id).unwrap(),
                "fixture sync transport is not ready");
            let public = recipient.store.ensure_sync_key().unwrap();
            let sender_public = sender.store.ensure_sync_key().unwrap();
            let target = SyncWriteTarget {
                fingerprint: recipient_id,
                stream_key: STREAM,
                box_id: recipient_id,
                key: &public,
            };
            sender.store.record_verified_sync_target(&target, None, || true).unwrap();
            let write = sender.store.prepare_sync_write(&target, sender_id, &sender_public.key_id(), true, true)
                .unwrap().expect("fixture sends a list");
            let _reservation = sender.store.reserve_sync_write(&target, sender_id, &write)
                .unwrap().expect("reserve the fixture list");
            sender.store.record_sync_delivery(&target, sender_id, &write).unwrap();
            assert_eq!(recipient.store.apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: sender_id,
                    stream_key: STREAM,
                    writer_box: sender_id,
                    own_box: recipient_id,
                    generation: write.generation().get() as u64,
                },
                write.plaintext(),
            ).unwrap(), SyncApplyOutcome::Applied);
        }

        fn pin_incarnation(rig: &Rig, id: &str, n: u128) {
            rig.store.force_credential_incarnation_for_test(id, &format!("{n:032x}"));
        }

        async fn list(rig: &Rig, channel: u16) -> Value {
            scoped_route_request(&rig.surface, &rig.admin, channel, OP_LIST_SCOPED, json!({})).await
        }

        fn row<'a>(reply: &'a Value, id: &str) -> &'a Value {
            reply["result"]["credentials"].as_array().unwrap().iter()
                .find(|row| row["id"] == id).expect("credential is visible")
        }

        fn assert_backed(rig: &Rig, reply: &Value, id: &str) -> String {
            let item = backing(rig, id);
            let digest = hex_digest(format!("ck-list-same-key/item/v1\0{item}").as_bytes());
            assert_eq!(row(reply, id)["same_key"], digest[..32]);
            assert!(!reply.to_string().contains(&item), "raw backing leaked");
            digest[..32].to_string()
        }

        fn backing(rig: &Rig, id: &str) -> String {
            db(rig).query_row(
                "SELECT item_id FROM sync_name_backing WHERE domain = 'credential' AND name = ?1",
                [id], |row| row.get(0),
            ).unwrap()
        }

        #[derive(Default)]
        struct Recordings {
            cases: Vec<Value>,
            static_refs: BTreeMap<String, String>,
            views: BTreeMap<String, String>,
        }

        impl Recordings {
            fn list(&mut self, case: &str, computer: &str, mut reply: Value) {
                let mut normalized = false;
                for row in reply["result"]["credentials"].as_array_mut().unwrap() {
                    if row["id"] == LOGIN {
                        continue;
                    }
                    if let Some(key) = row["same_key"].as_str() {
                        let number = self.static_refs.len() + 1;
                        row["same_key"] = json!(self.static_refs.entry(key.to_string())
                            .or_insert_with(|| format!("{number:032x}")));
                        normalized = true;
                    }
                }
                if normalized {
                    let view = &mut reply["result"]["view"];
                    let number = self.views.len() + 1;
                    let alias = base64::engine::general_purpose::STANDARD.encode(
                        ring::digest::digest(&ring::digest::SHA256, format!("fixture-view-{number}").as_bytes())
                            .as_ref(),
                    );
                    *view = json!(self.views.entry(view.as_str().unwrap().to_string()).or_insert(alias));
                }
                self.capture(case, computer, OP_LIST_SCOPED, reply);
            }

            fn watch(&mut self, case: &str, mut notice: Value) {
                notice["epoch"] = json!("00000000000000000000000000000000");
                if let Some(view) = self.views.get(notice["view"].as_str().unwrap()) {
                    notice["view"] = json!(view);
                }
                self.capture(case, "a", OP_WATCH_SCOPED, notice);
            }

            fn capture(&mut self, case: &str, computer: &str, method: &str, reply: Value) {
                self.cases.push(json!({
                    "case": case, "computer": computer,
                    "request": {"method": method, "params": {}}, "reply": reply,
                }));
            }
        }

        #[tokio::test]
        async fn same_key_scoped_two_store_recordings() {
            let mut a = empty_sync_rig();
            let b = empty_sync_rig();
            assert_ne!(a.db_path, b.db_path);
            for rig in [&a, &b] {
                rig.bind(1, reserved("inventory"));
                for id in [KEY, LOCAL, CONFLICT, LOGIN] {
                    rig.grant("inventory", id);
                }
            }
            a.bind(2, reserved("reader"));
            a.bind(3, reserved("signer"));
            a.bind(4, reserved("no-grant"));
            grant_for(&a.store, "reader", KEY, GrantOperation::Read);
            grant_for(&a.store, "signer", KEY, GrantOperation::Sign);

            a.store.create(KEY, &key_record("first")).unwrap();
            a.store.create(LOCAL, &key_record("local")).unwrap();
            pin_incarnation(&a, KEY, 1);
            pin_incarnation(&a, LOCAL, 2);
            // Even a leftover live backing cannot identify a row marked local-only.
            assert_eq!(db(&a).execute(
                "UPDATE credentials SET this_computer_only = 1 WHERE credential_id = ?1", [LOCAL],
            ).unwrap(), 1);
            let mut samples = Recordings::default();
            let initial = list(&a, 1).await;
            assert_eq!(row(&initial, KEY)["operations"], json!(["list"]));
            assert!(row(&initial, KEY).get("same_key").is_none());
            assert!(row(&initial, LOCAL).get("same_key").is_none());
            a.open(1, 41, json!({})).await;
            let first = a.notice(1, 41, 1).await;
            assert_eq!(first["view"], initial["result"]["view"]);
            samples.list("standalone_seed", "a", initial.clone());
            samples.watch("before_sync", first.clone());

            pair(&a, A);
            pair(&b, B);
            exchange(&a, A, &b, B);
            pin_incarnation(&b, KEY, 3);
            let a_shared = list(&a, 1).await;
            let b_shared = list(&b, 1).await;
            let first_key = assert_backed(&a, &a_shared, KEY);
            assert_eq!(assert_backed(&b, &b_shared, KEY), first_key);
            assert!(row(&a_shared, LOCAL).get("same_key").is_none());
            assert_eq!(b_shared["result"]["credentials"].as_array().unwrap().len(), 1);

            // All list bytes except the shared identity and the cursor stay the same.
            let mut before_shape = a_shared.clone();
            let rows = before_shape["result"]["credentials"].as_array_mut().unwrap();
            for row in rows {
                row.as_object_mut().unwrap().remove("same_key");
            }
            before_shape["result"]["view"] = initial["result"]["view"].clone();
            assert_eq!(before_shape, initial);
            let changed = a.notice(1, 41, 2).await;
            assert_ne!(changed["view"], first["view"]);
            assert_eq!(changed["view"], a_shared["result"]["view"]);
            assert_eq!(changed["keys"], first["keys"]);
            a.surface.watches.close_all();

            let read = list(&a, 2).await;
            assert_eq!(row(&read, KEY)["operations"], json!(["read"]));
            assert_eq!(assert_backed(&a, &read, KEY), first_key);
            let sign = list(&a, 3).await;
            assert_eq!(row(&sign, KEY)["operations"], json!(["sign"]));
            assert!(row(&sign, KEY).get("same_key").is_none());
            assert_eq!(list(&a, 4).await["result"]["credentials"], json!([]));
            let get = |channel| scoped_route_request(
                &a.surface, &a.admin, channel, OP_GET_SCOPED, json!({"credential_id": KEY}),
            );
            assert_eq!(get(1).await["result"]["error"]["code"], "not_found");
            let read_value = get(2).await;
            assert_eq!(read_value["result"]["credential_id"], KEY);
            assert!(read_value["result"].get("same_key").is_none());

            samples.list("shared_static_owner", "a", a_shared);
            samples.list("shared_static_other_computer", "b", b_shared);
            samples.watch("identity_disclosed", changed);
            samples.list("read_only", "a", read);
            samples.list("sign_only", "a", sign);

            a.store.overwrite_unconditional_audited(KEY, &key_record("owner-update"),
                AuditCtx::admin(AuditOp::Overwrite)).unwrap();
            exchange(&a, A, &b, B);
            for (name, rig) in [("a", &a), ("b", &b)] {
                let updated = list(rig, 1).await;
                assert_eq!(assert_backed(rig, &updated, KEY), first_key);
                assert_eq!(row(&updated, KEY)["record_version"], 2);
                samples.list("owner_bumps_version", name, updated);
            }

            a.store.remove_audited(KEY, AuditCtx::admin(AuditOp::Remove)).unwrap();
            a.store.create(KEY, &key_record("owner-replacement")).unwrap();
            exchange(&a, A, &b, B);
            pin_incarnation(&a, KEY, 4);
            pin_incarnation(&b, KEY, 5);
            let a_replaced = list(&a, 1).await;
            let b_replaced = list(&b, 1).await;
            let replacement_key = assert_backed(&a, &a_replaced, KEY);
            assert_ne!(replacement_key, first_key);
            assert_eq!(assert_backed(&b, &b_replaced, KEY), replacement_key);
            samples.list("owner_replaces_item", "a", a_replaced);
            samples.list("owner_replacement_received", "b", b_replaced);

            b.store.overwrite_unconditional_audited(KEY, &key_record("borrower-replacement"),
                AuditCtx::admin(AuditOp::Overwrite)).unwrap();
            exchange(&b, B, &a, A);
            pin_incarnation(&a, KEY, 6);
            pin_incarnation(&b, KEY, 7);
            let a_replaced = list(&a, 1).await;
            let b_replaced = list(&b, 1).await;
            let borrower_key = assert_backed(&b, &b_replaced, KEY);
            assert_ne!(borrower_key, replacement_key);
            assert_eq!(assert_backed(&a, &a_replaced, KEY), borrower_key);
            samples.list("other_computer_replaces_item", "b", b_replaced);
            samples.list("other_computer_replacement_received", "a", a_replaced);

            a.store.create(CONFLICT, &key_record("conflict-a")).unwrap();
            b.store.create(CONFLICT, &key_record("conflict-b")).unwrap();
            exchange(&a, A, &b, B);
            exchange(&b, B, &a, A);
            pin_incarnation(&a, CONFLICT, 8);
            pin_incarnation(&b, CONFLICT, 9);
            let a_conflict = list(&a, 1).await;
            let b_conflict = list(&b, 1).await;
            for rig in [&a, &b] {
                assert_eq!(rig.store.sync_conflict_for("credential", CONFLICT)
                    .unwrap().expect("both values are retained").candidates.len(), 2);
            }
            assert_ne!(assert_backed(&a, &a_conflict, CONFLICT), assert_backed(&b, &b_conflict, CONFLICT));
            samples.list("same_name_a_uses_its_own_item", "a", a_conflict);
            samples.list("same_name_b_uses_its_own_item", "b", b_conflict);

            record_login(&a, &b, &mut samples).await;
            pin_samples(&samples);
        }

        #[tokio::test]
        async fn same_key_scoped_withholds_untrusted_backings() {
            use p256::pkcs8::{EncodePrivateKey, LineEnding};
            use credentials_core::store::TokenKeyWriteMode;

            const TOKEN: &str = "tokenkey:appstoreconnect";
            let a = empty_sync_rig();
            let b = empty_sync_rig();
            a.store.create(KEY, &key_record("original")).unwrap();
            let signing_key = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
            let pem = signing_key.to_pkcs8_pem(LineEnding::LF).unwrap();
            a.store.store_token_key_audited(TOKEN, serde_json::to_vec(&json!({
                "issuer_id": "00000000-0000-0000-0000-000000000001", "key_id": "FIXTURE001",
                "private_key": pem.as_str(),
            })).unwrap(), &[], &["connector".into()], TokenKeyWriteMode::Create { media: None },
                "fixture", credentials_core::admin_approval::ApprovalGuard::EXEMPT,
            ).unwrap();
            for rig in [&a, &b] {
                rig.bind(1, reserved("inventory"));
                rig.grant("inventory", KEY);
                rig.grant("inventory", TOKEN);
            }
            pair(&a, A);
            pair(&b, B);
            exchange(&a, A, &b, B);
            let positive = list(&a, 1).await;
            let expected = assert_backed(&a, &positive, KEY);
            assert!(credentials_core::federation::is_lower_hex_16_bytes(&backing(&a, TOKEN)));
            assert_eq!(backing(&a, TOKEN), backing(&b, TOKEN));
            assert!(row(&positive, TOKEN).get("same_key").is_none());
            assert!(row(&list(&b, 1).await, TOKEN).get("same_key").is_none());
            let db = db(&a);
            let item: String = db.query_row(
                "SELECT item_id FROM sync_name_backing WHERE domain = 'credential' AND name = ?1",
                [KEY], |row| row.get(0),
            ).unwrap();
            for (damage, repair) in [
                ("UPDATE credentials SET state = 'corrupt' WHERE credential_id = ?1 AND ?2 IS NOT NULL",
                 "UPDATE credentials SET state = 'active' WHERE credential_id = ?1 AND ?2 IS NOT NULL"),
                ("UPDATE sync_owned_items SET corrupt = 1 WHERE name = ?1 AND item_id = ?2",
                 "UPDATE sync_owned_items SET corrupt = 0 WHERE name = ?1 AND item_id = ?2"),
                ("INSERT INTO sync_retired_items SELECT item_id, version FROM sync_owned_items WHERE name = ?1 AND item_id = ?2",
                 "DELETE FROM sync_retired_items WHERE item_id = ?2 AND ?1 IS NOT NULL"),
                ("INSERT INTO sync_held_rows VALUES ('credential', ?1, ?2, 'held-stream')",
                 "DELETE FROM sync_held_rows WHERE name = ?1 AND fingerprint = ?2"),
                ("INSERT INTO sync_name_backing (domain, name, item_id) VALUES ('secret', ?1, ?2)",
                 "DELETE FROM sync_name_backing WHERE domain = 'secret' AND name = ?1 AND item_id = ?2"),
                ("DELETE FROM sync_name_backing WHERE domain = 'credential' AND name = ?1 AND item_id = ?2",
                 "INSERT INTO sync_name_backing (domain, name, item_id) VALUES ('credential', ?1, ?2)"),
            ] {
                assert_eq!(db.execute(damage, (KEY, &item)).unwrap(), 1);
                assert!(row(&list(&a, 1).await, KEY).get("same_key").is_none(), "{damage}");
                assert_eq!(db.execute(repair, (KEY, &item)).unwrap(), 1);
                assert_eq!(assert_backed(&a, &list(&a, 1).await, KEY), expected);
            }
            let invalid = "ABCDEF0123456789ABCDEF0123456789";
            for table in ["sync_owned_items", "sync_name_backing"] {
                assert_eq!(db.execute(&format!("UPDATE {table} SET item_id = ?1 WHERE item_id = ?2"),
                    (invalid, &item)).unwrap(), 1);
            }
            assert!(row(&list(&a, 1).await, KEY).get("same_key").is_none());
        }

        async fn record_login(a: &Rig, b: &Rig, samples: &mut Recordings) {
            use credentials_core::store::HomeWatchCache;

            let mut login = roster_oauth_record();
            login.identity = Default::default();
            // An import has no sign-in wall clock to normalize.
            a.store.create_audited(LOGIN, &login, AuditCtx::admin(AuditOp::Import)).unwrap();
            pin_incarnation(a, LOGIN, 10);
            let candidate = a.store.home_watch_candidates_cached(&mut HomeWatchCache::default())
                .unwrap().into_iter().find(|row| row.credential_id == LOGIN).unwrap();
            assert!(candidate.is_refreshable());
            let home = format!("fed-computer:{A}");
            b.store.remote_watch_apply_audited(
                &home, "fixture-pair", &[RemoteWatchRow {
                    credential_id: candidate.credential_id,
                    state: RemoteHomeState::Active,
                    refresh_adapter: candidate.refresh_adapter,
                    identity: candidate.identity,
                    categories: a.store.categories(LOGIN).unwrap(),
                    provider_ids: Some(vec![]),
                    detected_plan: candidate.detected_plan,
                    home_version: candidate.record_version,
                    condition: None,
                    resource: candidate.resource,
                }], RemoteWatchApplyMode::Full, &[],
            ).unwrap();
            b.store.force_remote_incarnation_for_test(LOGIN, &format!("{:032x}", 11));
            let a_login = list(a, 1).await;
            let b_login = list(b, 1).await;
            let digest = hex_digest(format!("ck-list-same-key/login/v1\0{home}\0{LOGIN}").as_bytes());
            for listing in [&a_login, &b_login] {
                assert_eq!(row(listing, LOGIN)["same_key"], digest[..32]);
                assert!(!listing.to_string().contains(&home));
            }
            assert_eq!(row(&b_login, LOGIN)["shared_copy"], true);
            assert!(row(&a_login, LOGIN).get("shared_copy").is_none());
            samples.list("home_sign_in", "a", a_login);
            samples.list("remote_sign_in", "b", b_login);

            grant_for(&b.store, "signer", LOGIN, GrantOperation::Sign);
            b.bind(3, reserved("signer"));
            let sign = list(b, 3).await;
            assert_eq!(row(&sign, LOGIN)["operations"], json!(["sign"]));
            assert!(row(&sign, LOGIN).get("same_key").is_none());
            samples.list("remote_sign_in_sign_only", "b", sign);

            assert_eq!(db(a).execute("UPDATE settings SET value = ?1 WHERE name = ?2",
                ("fed-computer:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", credentials_core::federation::SELF_MEMBER_SETTING)).unwrap(), 1);
            assert!(row(&list(a, 1).await, LOGIN).get("same_key").is_none());
        }

        fn pin_samples(samples: &Recordings) {
            let directory = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
                .join("tests/fixtures/same-key-v1");
            let body = serde_json::to_string_pretty(&json!({"v": "same-key/v1", "cases": samples.cases})).unwrap()
                + "\n";
            assert!(!body.contains(MATERIAL));
            assert!(!body.contains("sk-ant-oat01-roster"));
            for forbidden in ["\"payload\"", "\"item_id\"", "\"account_id\"", "\"email\""] {
                assert!(!body.contains(forbidden));
            }
            let readme = std::fs::read(directory.join("README.md")).unwrap();
            let sums = format!("{}  README.md\n{}  samples.json\n", hex_digest(&readme), hex_digest(body.as_bytes()));
            for (file, bytes) in [("samples.json", body.as_bytes()), ("SHA256SUMS", sums.as_bytes())] {
                let path = directory.join(file);
                if std::env::var("CK_EMIT_SAME_KEY_VECTORS").as_deref() == Ok("1") {
                    std::fs::write(path, bytes).unwrap();
                } else {
                    assert_eq!(std::fs::read(path).unwrap(), bytes, "changed fixture: {file}");
                }
            }
        }
    }

    struct Rig {
        surface: Arc<ReadSurface>,
        admin: Arc<admin_surface::AdminSurface>,
        store: Arc<EncryptedStore>,
        db_path: std::path::PathBuf,
        _root: TestTempDir,
        routes: Arc<RouteEpochs>,
        egress: Egress,
        rx: mpsc::Receiver<Frame>,
        _control: mpsc::Receiver<Frame>,
    }

    impl Rig {
        fn new() -> Self {
            let (surface, admin, store, db_path, root) = scoped_rig_with_db(149);
            let (control, control_rx) = mpsc::channel(8);
            let (route, rx) = mpsc::channel(256);
            Self {
                surface,
                admin,
                store,
                db_path,
                _root: root,
                routes: Arc::new(RouteEpochs::default()),
                egress: Egress { control, route },
                rx,
                _control: control_rx,
            }
        }

        fn bind(&self, channel: u16, principal: subc_protocol::Principal) {
            self.routes.install(channel, 1);
            self.admin.record_bind_at(channel, 1, principal, "");
        }

        async fn dispatch(
            &self,
            channel: u16,
            corr: u64,
            ty: FrameType,
            method: &str,
            params: serde_json::Value,
        ) {
            let mut flags = Flags::new(false, Priority::Interactive, false);
            if method == OP_WATCH_SCOPED {
                flags.0 |= FLAG_SUBSCRIPTION;
            }
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                ty,
                flags,
                channel,
                1,
                corr,
                if matches!(ty, FrameType::Cancel | FrameType::Goodbye) {
                    Vec::new()
                } else {
                    serde_json::to_vec(&json!({ "method":method, "params":params })).unwrap()
                },
            )
            .unwrap();
            assert!(handle_frame(
                frame,
                &self.egress,
                &self.surface,
                &self.admin,
                &self.routes
            )
            .await
            .unwrap());
        }

        async fn open(&self, channel: u16, corr: u64, params: serde_json::Value) {
            self.dispatch(channel, corr, FrameType::Request, OP_WATCH_SCOPED, params)
                .await;
        }

        async fn next(&mut self) -> Frame {
            tokio::time::timeout(Duration::from_secs(3), self.rx.recv())
                .await
                .expect("notice deadline")
                .expect("egress open")
        }

        async fn notice(&mut self, channel: u16, corr: u64, seq: u64) -> serde_json::Value {
            let frame = self.next().await;
            assert_eq!(frame.header.ty, FrameType::StreamData);
            assert_eq!(
                (frame.header.channel, frame.header.epoch, frame.header.corr),
                (channel, 1, corr)
            );
            assert_eq!(
                frame.header.flags.admission_class(),
                Some(AdmissionClass::Sheddable)
            );
            let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(body["kind"], "changed");
            assert_eq!(body["seq"], seq);
            assert_eq!(body.as_object().unwrap().len(), 5);
            let epoch = body["epoch"].as_str().unwrap();
            assert_eq!(epoch.len(), 32);
            assert!(epoch.bytes().all(|byte| byte.is_ascii_hexdigit()));
            body
        }

        async fn quiet(&mut self) {
            assert!(
                tokio::time::timeout(Duration::from_millis(400), self.rx.recv())
                    .await
                    .is_err(),
                "unexpected extra notice"
            );
        }

        fn grant(&self, caller: &str, id: &str) {
            grant_for(&self.store, caller, id, GrantOperation::List);
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.surface.watches.close_all();
        }
    }

    #[tokio::test]
    async fn scoped_watch_retries_only_after_backoff_during_a_persistent_failure() {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::time::{advance, pause, timeout};

        let mut rig = Rig::new();
        let id = "apikey:retry-watch";
        rig.bind(52, reserved("inventory-watcher"));
        rig.open(52, 1, json!({})).await;
        let initial = rig.notice(52, 1, 1).await;
        let mut completed = rig.surface.watches.completed.subscribe();
        completed.wait_for(|count| *count == 1).await.unwrap();

        pause();
        let fault = &rig.surface.scoped_snapshot_unavailable_for_test;
        fault.store(true, SeqCst);
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"fixture".to_vec(), None);
        rig.store.create(id, &record).unwrap();
        rig.grant("inventory-watcher", id);
        completed.changed().await.unwrap();
        assert_eq!(*completed.borrow(), 2);

        async fn retry(
            completed: &mut tokio::sync::watch::Receiver<u64>,
            pause_secs: u64,
            expected: u64,
        ) {
            assert!(timeout(Duration::from_millis(pause_secs * 1_000 - 1), completed.changed())
                .await.is_err(), "snapshot retried before its {pause_secs}s backoff");
            advance(Duration::from_millis(1)).await;
            completed.changed().await.unwrap();
            assert_eq!(*completed.borrow(), expected);
        }

        for (index, seconds) in [1, 2, 4, 8, 16, 30, 30].into_iter().enumerate() {
            retry(&mut completed, seconds, 3 + index as u64).await;
            assert!(rig.rx.try_recv().is_err(), "failed snapshots must not emit a notice");
        }
        fault.store(false, SeqCst);
        retry(&mut completed, 30, 10).await;
        let recovered = rig.notice(52, 1, 2).await;
        assert_ne!(initial["view"], recovered["view"]);

        rig.surface.scoped_snapshot_unavailable_for_test.store(true, SeqCst);
        rig.store.create("apikey:retry-trigger", &record).unwrap();
        completed.changed().await.unwrap();
        assert_eq!(*completed.borrow(), 11);
        retry(&mut completed, 1, 12).await;
        let cancelled = tokio::time::Instant::now();
        rig.dispatch(52, 1, FrameType::Cancel, "", json!({})).await;
        assert_cancelled_watch(&rig.next().await, 52, 1, 1);
        assert_eq!(tokio::time::Instant::now(), cancelled);
    }

    #[tokio::test(start_paused = true)]
    async fn grant_revoke_barrier_watch_retries_a_failed_account_change_snapshot() {
        let mut rig = Rig::new();
        rig.bind(52, reserved("inventory-watcher"));
        let id = "apikey:gate-watch";
        rig.store.create(id, &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"fixture".to_vec(), None)).unwrap();
        rig.grant("inventory-watcher", id);
        let conn = rusqlite::Connection::open(&rig.db_path).unwrap();
        conn.execute("UPDATE read_grants SET provenance='card' WHERE selector=?1", [id]).unwrap();
        let barrier = rig.store.grant_revoke_barrier();
        barrier.arm();
        let first = barrier.bind("box_original").unwrap();
        barrier.drained(&first);
        rig.open(52, 1, json!({})).await;
        let open = rig.notice(52, 1, 1).await;

        rig.surface.force_scoped_grant_lookup_error_for_test();
        let second = rig.store.grant_revoke_barrier().bind("box_replacement").unwrap();
        let later = "apikey:gate-watch-later";
        rig.store.create(later, &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"fixture".to_vec(), None)).unwrap();
        rig.grant("inventory-watcher", later);
        // Long enough for its own retries. The next notice is still number 2.
        tokio::time::sleep(Duration::from_secs(120)).await;
        rig.store.grant_revoke_barrier().drained(&second);
        assert_ne!(open["view"], rig.notice(52, 1, 2).await["view"]);
    }

    #[tokio::test(start_paused = true)]
    async fn grant_revoke_barrier_list_is_refused_rather_than_shortened() {
        let rig = Rig::new();
        let id = "apikey:gate-list";
        let caller = "gate-list-reader";
        rig.bind(52, reserved(caller));
        rig.store.create(id, &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"fixture".to_vec(), None)).unwrap();
        rig.grant(caller, id);
        grant_for(&rig.store, caller, id, GrantOperation::Read);
        let conn = rusqlite::Connection::open(&rig.db_path).unwrap();
        let mark = |operation, provenance| {
            assert_eq!(conn.execute("UPDATE read_grants SET provenance=?1 WHERE selector=?2 AND operation=?3", rusqlite::params![provenance, id, operation]).unwrap(), 1);
        };
        mark("list", "card");
        mark("read", "card");
        let barrier = rig.store.grant_revoke_barrier();
        barrier.arm();
        let binding = barrier.bind("box_list").unwrap();
        let list = || routed_json(&rig.surface, &rig.admin, 52, OP_LIST_SCOPED, json!({}));
        let uses = || {
            rig.store.recent_auth_events(32).unwrap().into_iter()
                .filter(|event| event.credential_id == OP_LIST_SCOPED && event.kind == "scoped_first_use")
                .map(|event| event.detail.unwrap()).collect::<std::collections::BTreeSet<_>>()
        };
        let pending = json!({"result": {"error": {"code": "grant_revocations_pending", "class": "transient"}}});
        let asked = tokio::time::Instant::now();
        assert_eq!(list().await, pending);
        assert_eq!(asked.elapsed(), Duration::from_secs(2));
        // A permission that doesn't wait can't make up for one that does.
        mark("list", "operator");
        assert_eq!(list().await, pending);
        assert!(uses().is_empty());

        barrier.drained(&binding);
        let open = list().await;
        let operations = open["result"]["credentials"][0]["operations"].as_array().unwrap();
        assert_eq!(operations.len(), 2);
        assert!(operations.contains(&json!("read")));
        assert!(operations.contains(&json!("list")));
        assert_eq!(uses(), ["read".to_owned()].into());

        mark("read", "operator");
        barrier.bind("box_list_next").unwrap();
        assert_eq!(list().await, open, "permissions from the command line never wait");
    }

    #[tokio::test]
    async fn grant_revoke_barrier_watch_initial_snapshot_failure_is_terminal() {
        let mut rig = Rig::new();
        rig.bind(53, reserved("inventory-watcher"));
        rig.store.grant_revoke_barrier().arm();
        rig.store.grant_revoke_barrier().bind("box_original").unwrap();
        rig.surface.force_scoped_grant_lookup_error_for_test();
        rig.store.grant_revoke_barrier().bind("box_replacement").unwrap();
        rig.open(53, 1, json!({})).await;
        let frame = rig.next().await;
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap(), json!({
            "result": {"error": {"code": "store_error", "class": "transient"}}
        }));
    }

    #[tokio::test]
    async fn scoped_list_keeps_openai_api_key_route_distinct_from_its_vendor() {
        let mut rig = Rig::new();
        let id = "apikey:openai:work";
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"fixture-key".to_vec(), None);
        rig.store.create(id, &record).unwrap();
        let defaults = credentials_core::catalog::default_provider_ids(id)
            .iter()
            .map(|id| (*id).to_owned())
            .collect::<Vec<_>>();
        rig.store
            .set_providers_audited(id, SetProvidersMode::Set, &defaults, AuditCtx::admin(AuditOp::SetProviders))
            .unwrap();
        rig.bind(1, reserved("openai-reader"));
        rig.grant("openai-reader", id);

        rig.dispatch(1, 1, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
        let frame = rig.next().await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        let row = &reply["result"]["credentials"][0];
        assert_eq!(row["id"], id);
        assert_eq!(row["provider_ids"], json!(["openai-platform"]));
        assert_eq!(row["serves"], json!(["openai"]));
        assert_eq!(row["fusiform_provider_id"], "openai");
    }

    async fn scoped_login_result(method: &str, id: &str, adapter: &str) -> serde_json::Value {
        let mut rig = Rig::new();
        let mut record = roster_oauth_record();
        record.refresh_adapter = Some(adapter.to_owned());
        rig.store.create(id, &record).unwrap();
        for operation in [GrantOperation::Read, GrantOperation::List] {
            grant_for(&rig.store, "login-reader", id, operation);
        }
        rig.bind(1, reserved("login-reader"));
        let params = if method == OP_GET_SCOPED {
            json!({"credential_id": id})
        } else {
            json!({})
        };
        rig.dispatch(1, 11, FrameType::Request, method, params).await;
        let frame = rig.next().await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let mut body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        if method == OP_GET_SCOPED {
            assert_eq!(body["result"]["credential_id"], id);
            assert_eq!(body["result"]["payload"], json!(record.payload.expose()));
            body["result"].take()
        } else {
            let rows = body["result"]["credentials"].as_array_mut().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["id"], id);
            assert_eq!(rows[0]["refresh_adapter"], adapter);
            rows[0].take()
        }
    }

    macro_rules! login_hosts_tests {
        ($get:ident, $list:ident, $adapter:literal, $($host:literal),+) => {
            #[tokio::test]
            async fn $get() {
                let get = scoped_login_result(OP_GET_SCOPED, "oauth:scoped-login", $adapter).await;
                assert_eq!(get["hosts"], json!([$($host),+]));
                assert!(get.get("auth").is_none());
                assert!(get.get("invalid_key").is_none());
            }

            #[tokio::test]
            async fn $list() {
                let row = scoped_login_result(OP_LIST_SCOPED, "oauth:scoped-login", $adapter).await;
                assert_eq!(row["hosts"], json!([$($host),+]));
                assert!(row.get("auth").is_none());
                assert!(row.get("invalid_key").is_none());
            }
        };
    }

    login_hosts_tests!(login_hosts_anthropic_get, login_hosts_anthropic_list, "anthropic", "api.anthropic.com");
    login_hosts_tests!(login_hosts_chatgpt_get, login_hosts_chatgpt_list, "openai", "chatgpt.com");
    login_hosts_tests!(login_hosts_antigravity_get, login_hosts_antigravity_list, "antigravity", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com");
    login_hosts_tests!(login_hosts_xai_get, login_hosts_xai_list, "xai", "api.x.ai");
    login_hosts_tests!(login_hosts_meta_get, login_hosts_meta_list, "meta", "api.meta.ai");

    #[tokio::test]
    async fn login_hosts_absent_for_other_adapters_even_with_a_known_id() {
        for method in [OP_GET_SCOPED, OP_LIST_SCOPED] {
            let result = scoped_login_result(method, "oauth:anthropic", "google").await;
            for field in ["hosts", "auth", "invalid_key"] {
                assert!(result.get(field).is_none(), "{method} must omit {field}");
            }
        }
    }

    #[tokio::test]
    async fn scoped_xai_hosts_distinguish_keys_from_logins() {
        for remote in [false, true] {
            let rig = Rig::new();
            rig.bind(1, reserved("xai-reader"));
            let key_hosts = json!(["api.grok.com", "api.x.ai"]);
            let login_hosts = json!(["api.x.ai"]);
            let cases = [
                ("apikey:xai", None, &key_hosts),
                ("apikey:xai:work", None, &key_hosts),
                ("oauth:xai", Some("xai"), &login_hosts),
                ("oauth:xai:work", Some("xai"), &login_hosts),
            ];
            for (id, adapter, _) in cases {
                if remote {
                    rig.store
                        .remote_add_audited(&credentials_core::federation::NewRemoteRecord {
                            credential_id: id.into(),
                            home_member: "fed-computer:aa11bb22cc33dd44ee55ff6600112233".into(),
                            refresh_adapter: adapter.map(str::to_owned),
                            detected_plan: None,
                            identity: Default::default(),
                            home_version: 3,
                            categories: Vec::new(),
                            provider_ids: Vec::new(),
                        })
                        .unwrap();
                } else {
                    let record = if let Some(adapter) = adapter {
                        let mut record = roster_oauth_record();
                        record.refresh_adapter = Some(adapter.into());
                        record
                    } else {
                        VaultRecord::new_static(
                            CredentialKind::ApiKey, "test", b"fixture-key".to_vec(), None,
                        )
                    };
                    rig.store.create(id, &record).unwrap();
                    grant_for(&rig.store, "xai-reader", id, GrantOperation::Read);
                }
                rig.grant("xai-reader", id);
            }

            let list = scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
            let rows = list["result"]["credentials"].as_array().unwrap();
            assert_eq!(rows.len(), cases.len());
            for (id, adapter, hosts) in cases {
                let row = rows.iter().find(|row| row["id"] == id).unwrap();
                assert_eq!(&row["hosts"], hosts, "list {id} (remote: {remote})");
                if !remote {
                    let get = scoped_route_request(
                        &rig.surface, &rig.admin, 1, OP_GET_SCOPED, json!({"credential_id": id}),
                    )
                    .await;
                    let get = &get["result"];
                    assert_eq!(get["credential_id"], id);
                    assert_eq!(&get["hosts"], hosts, "get {id}");
                    if adapter.is_some() {
                        assert!(get.get("auth").is_none());
                        assert!(get.get("invalid_key").is_none());
                    } else {
                        assert_eq!(get["auth"], json!({"header": "authorization", "scheme": "bearer"}));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn watch_scoped_refusal_backpressure_does_not_block_control() {
        for params in [json!({}), json!({"unknown_param":true})] {
            let mut rig = Rig::new();
            let (route, rx) = mpsc::channel(1);
            rig.egress.route = route;
            rig.rx = rx;
            rig.bind(1, reserved("watcher"));
            rig.surface.watches.finish_all().await.unwrap();
            let filler = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                1,
                1,
                77,
                Vec::new(),
            )
            .unwrap();
            rig.egress.route.try_send(filler).unwrap();
            tokio::time::timeout(Duration::from_millis(100), rig.open(1, 11, params.clone()))
                .await
                .expect("watch refusal must not block ingress on route backpressure");
            let ping = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Ping,
                control_flags(),
                0,
                0,
                88,
                Vec::new(),
            )
            .unwrap();
            handle_frame(ping, &rig.egress, &rig.surface, &rig.admin, &rig.routes)
                .await
                .unwrap();
            assert_eq!(rig._control.try_recv().unwrap().header.ty, FrameType::Pong);
            assert_eq!(rig.rx.try_recv().unwrap().header.corr, 77);
            let refusal = rig.next().await;
            assert_eq!(refusal.header.corr, 11);
            if params == json!({}) {
                assert_eq!(refusal.header.ty, FrameType::Response);
                assert_scoped_not_found(&serde_json::from_slice(&refusal.body).unwrap());
            } else {
                assert_eq!(refusal.header.ty, FrameType::Error);
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&refusal.body).unwrap()["code"],
                    "invalid_params"
                );
            }
        }
    }

    #[tokio::test]
    async fn watch_scoped_accepts_request_without_subscription_flag() {
        let mut rig = Rig::new();
        rig.bind(1, reserved("watcher"));
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            1,
            1,
            11,
            serde_json::to_vec(&json!({"method":OP_WATCH_SCOPED,"params":{}})).unwrap(),
        )
        .unwrap();
        assert!(!frame.header.flags.is_subscription());
        handle_frame(frame, &rig.egress, &rig.surface, &rig.admin, &rig.routes)
            .await
            .unwrap();
        rig.notice(1, 11, 1).await;
    }

    #[tokio::test]
    async fn watch_scoped_accepts_request_with_subscription_flag() {
        let mut rig = Rig::new();
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        rig.notice(1, 11, 1).await;
    }

    #[tokio::test]
    async fn draining_keeps_ping_live_while_watch_end_waits_for_route_capacity() {
        use std::{future::Future, task::Poll};

        let mut rig = Rig::new();
        let (route, rx) = mpsc::channel(1);
        rig.egress.route = route;
        rig.rx = rx;
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        rig.notice(1, 11, 1).await;
        let filler = Frame::build_with_version(PROTOCOL_VERSION, FrameType::Response,
            control_flags(), 1, 1, 77, Vec::new()).unwrap();
        rig.egress.route.try_send(filler).unwrap();
        let body = serde_json::to_vec(&subc_protocol::session::ModuleControlCommand::Draining {
            reason: subc_protocol::RouteCloseReason::Reload, deadline_ms: 4_102_444_800_000,
        }).unwrap();
        let control = |ty, corr, body| Frame::build_with_version(PROTOCOL_VERSION, ty,
            control_flags(), 0, 0, corr, body).unwrap();
        {
            let mut handling = std::pin::pin!(handle_frame(control(FrameType::Push, 0, body),
                &rig.egress, &rig.surface, &rig.admin, &rig.routes));
            let keep_reading = std::future::poll_fn(|cx| Poll::Ready(handling.as_mut().poll(cx))).await;
            assert!(matches!(keep_reading, Poll::Ready(Ok(true))), "route capacity blocked the frame loop");
        }
        handle_frame(control(FrameType::Ping, 88, Vec::new()),
            &rig.egress, &rig.surface, &rig.admin, &rig.routes).await.unwrap();
        assert_eq!(rig._control.try_recv().unwrap().header.ty, FrameType::Pong);
        assert_eq!(rig.rx.try_recv().unwrap().header.corr, 77);
        let end = rig.next().await;
        assert_eq!((end.header.ty, end.header.corr), (FrameType::StreamEnd, 11));
        assert!(rig.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn watch_scoped_drain_and_shutdown_end_before_closing() {
        for ty in [FrameType::Push, FrameType::Goodbye] {
            let mut rig = Rig::new();
            for channel in 1..=2 {
                rig.bind(channel, reserved("watcher"));
                rig.open(channel, u64::from(channel) + 10, json!({})).await;
                rig.notice(channel, u64::from(channel) + 10, 1).await;
            }
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                ty,
                control_flags(),
                0,
                0,
                0,
                if ty == FrameType::Goodbye {
                    Vec::new()
                } else {
                    serde_json::to_vec(&subc_protocol::session::ModuleControlCommand::Draining {
                        reason: subc_protocol::RouteCloseReason::Reload,
                        deadline_ms: 4102444800000,
                    })
                    .unwrap()
                },
            )
            .unwrap();
            let keep_open = handle_frame(frame, &rig.egress, &rig.surface, &rig.admin, &rig.routes)
                .await
                .unwrap();
            assert_eq!(keep_open, ty != FrameType::Goodbye);
            let mut frames = if keep_open {
                [rig.next().await, rig.next().await]
            } else {
                [
                    rig.rx.try_recv().expect("first STREAM_END queued before closing"),
                    rig.rx.try_recv().expect("second STREAM_END queued before closing"),
                ]
            };
            frames.sort_by_key(|frame| frame.header.channel);
            for (index, frame) in frames.iter().enumerate() {
                assert_eq!(frame.header.ty, FrameType::StreamEnd);
                assert_eq!(frame.header.corr, index as u64 + 11);
                assert_eq!(frame.header.epoch, 1);
            }
            rig.open(1, 99, json!({})).await;
            let refusal = rig.next().await;
            assert_eq!(refusal.header.ty, FrameType::Response);
            assert_scoped_not_found(&serde_json::from_slice(&refusal.body).unwrap());
            rig.quiet().await;
        }
    }

    #[tokio::test]
    async fn watch_scoped_wire_fixture_is_producer_generated() {
        let mut rig = Rig::new();
        rig.store.force_credential_incarnation_for_test(
            "apikey:active",
            "0123456789abcdef0123456789abcdef",
        );
        rig.grant("watcher", "apikey:active");
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let first = rig.notice(1, 11, 1).await;
        rig.store.invalidate("apikey:active").unwrap();
        let second = rig.notice(1, 11, 2).await;
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
            .join("tests/fixtures/enrollment_wire_contract.json");
        let mut text = std::fs::read_to_string(&path).unwrap();
        let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
        let row = fixture["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["op"] == OP_WATCH_SCOPED)
            .unwrap();
        assert_eq!(
            row["request"],
            serde_json::to_string(&ListScopedParams {
                enrollment_token: None
            })
            .unwrap()
        );
        assert_eq!(row["success_cases"].as_array().unwrap().len(), 2);
        assert_eq!(row["success"].as_array().unwrap().len(), 2);
        for (index, mut notice) in [first, second].into_iter().enumerate() {
            // Only the boot nonce is nondeterministic; every other byte is emitted
            // by the daemon request path, not re-created by the fixture test.
            notice["epoch"] = json!("00000000000000000000000000000000");
            let produced = serde_json::to_string(&notice).unwrap();
            if std::env::var_os("UPDATE_ENROLLMENT_WIRE_FIXTURE").is_some() {
                let old = serde_json::to_string(&row["success"][index]).unwrap();
                assert_eq!(
                    text.matches(&old).count(),
                    1,
                    "fixture value must be unique"
                );
                text = text.replacen(&old, &serde_json::to_string(&produced).unwrap(), 1);
            } else {
                assert_eq!(row["success"][index], produced, "producer watch notice drifted; regenerate with UPDATE_ENROLLMENT_WIRE_FIXTURE=1");
            }
        }
        if std::env::var_os("UPDATE_ENROLLMENT_WIRE_FIXTURE").is_some() {
            std::fs::write(path, text).unwrap();
        }
    }

    #[tokio::test]
    async fn watch_scoped_home_watch_provider_ids_reach_listing_and_move_view() {
        use credentials_core::federation::{RemoteHomeState, RemoteWatchApplyMode, RemoteWatchRow};
        let mut rig = Rig::new();
        let home = "fed-computer:aa11bb22cc33dd44ee55ff6600112233";
        let mut row = RemoteWatchRow {
            credential_id: "oauth:shared".into(),
            state: RemoteHomeState::Active,
            refresh_adapter: Some("anthropic".into()),
            identity: Default::default(),
            categories: vec!["llm-provider".into()],
            provider_ids: Some(vec!["anthropic".into()]),
            detected_plan: None,
            home_version: 1,
            condition: None,
            resource: None,
        };
        assert_eq!(
            rig.store
                .remote_watch_apply_audited(
                    home, "pair", std::slice::from_ref(&row), RemoteWatchApplyMode::Full, &[],
                )
                .unwrap()
                .inserted,
            1
        );
        rig.grant("watcher", &row.credential_id);
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        let listing =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(
            listing["result"]["credentials"][0]["provider_ids"], json!(["anthropic"])
        );
        assert_eq!(listing["result"]["credentials"][0]["hosts"], json!(["api.anthropic.com"]));
        assert_eq!(listing["result"]["view"], initial["view"]);
        let writes = rig.store.subscribe_writes();
        row.provider_ids = Some(vec!["openai".into()]);
        assert_eq!(
            rig.store
                .remote_watch_apply_audited(home, "pair", &[row], RemoteWatchApplyMode::Full, &[])
                .unwrap()
                .updated,
            1
        );
        assert!(writes.has_changed().unwrap());
        let changed = rig.notice(1, 11, 2).await;
        assert_ne!(changed["view"], initial["view"]);
        assert_eq!(changed["keys"], initial["keys"]);
        let listing =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(listing["result"]["credentials"][0]["provider_ids"], json!(["openai"]));
        assert_eq!(listing["result"]["view"], changed["view"]);
    }

    #[tokio::test]
    async fn watch_scoped_metadata_changes_each_emit_once() {
        let mut rig = Rig::new();
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let mut previous = rig.notice(1, 11, 1).await;
        for (index, mutation) in [
            "grant",
            "category",
            "provider",
            "plan",
            "plan-since",
            "plan-since-clear",
            "state",
        ]
        .iter()
        .enumerate()
        {
            match *mutation {
                "grant" => rig.grant("watcher", "apikey:active"),
                "category" => {
                    rig.store
                        .set_categories_audited(
                            "apikey:active",
                            SetCategoryMode::Add,
                            &["watch-test".into()],
                            AuditCtx::admin(AuditOp::SetCategory),
                        )
                        .unwrap();
                }
                "provider" => {
                    rig.store
                        .set_providers_audited(
                            "apikey:active",
                            SetProvidersMode::Set,
                            &["anthropic".into()],
                            AuditCtx::admin(AuditOp::SetProviders),
                        )
                        .unwrap();
                }
                "plan" => {
                    rig.store
                        .set_plan_audited(
                            "apikey:active",
                            Some("pro"),
                            AuditCtx::admin(AuditOp::SetPlan),
                        )
                        .unwrap();
                }
                "plan-since" | "plan-since-clear" => {
                    rig.store
                        .set_plan_since_audited(
                            "apikey:active",
                            Some("pro"),
                            (*mutation == "plan-since").then_some(1),
                            AuditCtx::admin(AuditOp::SetPlan),
                        )
                        .unwrap();
                }
                "state" => rig.store.invalidate("apikey:active").unwrap(),
                _ => unreachable!(),
            }
            let notice = rig.notice(1, 11, index as u64 + 2).await;
            assert_ne!(previous["view"], notice["view"], "{mutation}");
            assert_eq!(previous["epoch"], notice["epoch"]);
            previous = notice;
            rig.quiet().await;
        }
    }

    #[tokio::test]
    async fn list_scoped_hosts_use_local_descriptors_for_local_and_remote_rows() {
        let rig = Rig::new();
        rig.store
            .set_registered_provider_settings_audited(
                "customdescriptor",
                &[],
                &[],
                Some(&credentials_core::store::RegisteredProviderSettings {
                    hosts: vec!["api.example.com".into()],
                    auth_header: Some("x-api-key".into()),
                    auth_scheme: Some("raw".into()),
                    fusiform_provider_id: None,
                }),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap();
        rig.store
            .set_registered_provider_audited(
                "nodescriptor",
                &[],
                &[],
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap();
        for remote in [false, true] {
            for (id, hosts) in [
                ("apikey:openai", Some(json!(["api.openai.com"]))),
                (
                    "apikey:nanogpt",
                    Some(json!(["api.nano-gpt.com", "nano-gpt.com"])),
                ),
                ("apikey:customdescriptor", Some(json!(["api.example.com"]))),
                ("apikey:nodescriptor", None),
                ("apikey:searxng", None),
                ("apikey:typesafe", Some(json!(["api.typesafe.ai"]))),
                ("apikey:kagi", None),
                ("oauth:anthropic", None),
                ("cookie:openai", None),
                ("manual:openai", None),
            ] {
                let id = format!("{id}:{}", if remote { "remote" } else { "local" });
                if remote {
                    rig.store
                        .remote_add_audited(&credentials_core::federation::NewRemoteRecord {
                            provider_ids: Vec::new(),
                            credential_id: id.clone(),
                            home_member: "fed-computer:aa11bb22cc33dd44ee55ff6600112233".into(),
                            refresh_adapter: None,
                            detected_plan: None,
                            identity: Default::default(),
                            home_version: 3,
                            categories: Vec::new(),
                        })
                        .unwrap();
                } else {
                    rig.store
                        .create(
                            &id,
                            &VaultRecord::new_static(
                                CredentialKind::ApiKey,
                                "test",
                                b"test-key".to_vec(),
                                None,
                            ),
                        )
                        .unwrap();
                }
                rig.grant("watcher", &id);
                let listing = rig
                    .surface
                    .list_scoped(
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&reserved("watcher"))).cloned(),
                        ),
                        &read_surface::ListScopedParams {
                            enrollment_token: None,
                        },
                    )
                    .unwrap();
                let row = listing.credentials.iter().find(|row| row.id == id).unwrap();
                let wire = serde_json::to_value(row).unwrap();
                assert_eq!(wire.get("hosts"), hosts.as_ref(), "{id}");
                let fusiform_id = match id.split(':').nth(1) {
                    Some("openai") if id.starts_with("apikey:") => Some("openai"),
                    Some("anthropic") if id.starts_with("oauth:") => Some("anthropic"),
                    Some("nanogpt") => Some("nano-gpt"),
                    Some("typesafe") => Some("typesafe"),
                    Some("searxng") => Some("searxng"),
                    Some("kagi") => Some("kagi"),
                    _ => None,
                };
                assert_eq!(
                    wire.get("fusiform_provider_id")
                        .and_then(serde_json::Value::as_str),
                    fusiform_id,
                    "{id}"
                );
            }
        }
    }

    #[tokio::test]
    async fn scoped_inventory_keeps_registry_and_conditions_with_the_admitted_row_version() {
        use credentials_core::store::{AuthEventPrincipal, ConditionReport, RegisteredProviderSettings};

        let rig = Rig::new();
        let id = "oauth:antigravity:snapshot";
        let record = oauth_record_with_adapter("antigravity");
        rig.store.create(id, &record).unwrap();
        rig.grant("watcher", id);
        let incarnation = rig.store.credential_incarnation(id).unwrap();
        let link = super::consumer_condition_tests::verification_link();
        assert!(rig.store.report_condition_in_incarnation(id, 1, &incarnation,
            ConditionReport { reason: "provider_verification_required", provider_status: 403, action_url: Some(link.as_str()) },
            AuditCtx::route_admin(AuditOp::ReportCondition, "condition-reporter"),
            AuthEventPrincipal::Reserved("condition-reporter")).unwrap());
        let replace_registry = |store: &EncryptedStore, host: &str| {
            assert!(store.set_registered_provider_settings_audited("antigravity", &[], &[],
                Some(&RegisteredProviderSettings {
                    hosts: vec![host.into()], auth_header: Some("x-api-key".into()),
                    auth_scheme: Some("raw".into()), fusiform_provider_id: None,
                }), AuditCtx::admin(AuditOp::ProviderSet)).unwrap());
        };
        replace_registry(&rig.store, "api.example.com");
        let caller = federation::ingress::ScopedCaller::hand_only(Some(reserved("watcher")));
        let params = read_surface::ListScopedParams { enrollment_token: None };
        let before = rig.surface.list_scoped(&caller, &params).unwrap();
        let row = serde_json::to_value(&before.credentials[0]).unwrap();
        assert!(row.get("condition").is_some());
        let store = rig.store.clone();
        rig.surface.set_incarnation_hook("inventory-projection", move || {
            store.overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite)).unwrap();
            replace_registry(&store, "other.example.com");
        });
        let during = rig.surface.watch_scoped(&caller, &params).unwrap();
        assert_eq!(during.0, before.view);
        let after = rig.surface.list_scoped(&caller, &params).unwrap();
        assert_ne!(after.view, before.view);
        assert!(serde_json::to_value(&after.credentials[0]).unwrap().get("condition").is_none());
    }

    #[tokio::test]
    async fn watch_scoped_mcp_resource_moves_view_on_create_path_change_and_removal() {
        let mut rig = Rig::new();
        let id = "oauth:mcp:team";
        let before = "https://server.example.test/team/mcp";
        let after = "https://server.example.test/other/mcp";
        rig.bind(1, reserved("mcp-reader"));
        rig.grant("mcp-reader", id);
        grant_for(&rig.store, "mcp-reader", id, GrantOperation::Read);
        rig.open(1, 11, json!({})).await;
        let empty = rig.notice(1, 11, 1).await;

        let mut record = roster_oauth_record();
        record.refresh_adapter = Some("mcp".into());
        record.resource = Some(before.into());
        record.expires_at_ms = Some(i64::MAX);
        record.oauth.as_mut().unwrap().token_url = "https://authorization.example.test/token".into();
        rig.store.create(id, &record).unwrap();
        let created = rig.notice(1, 11, 2).await;

        rig.dispatch(1, 12, FrameType::Request, OP_GET_SCOPED, json!({"credential_id":id})).await;
        let reply: serde_json::Value = serde_json::from_slice(&rig.next().await.body).unwrap();
        assert_eq!(reply["result"]["hosts"], json!(["server.example.test"]));

        record.resource = Some(after.into());
        rig.store.overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite)).unwrap();
        let updated = rig.notice(1, 11, 3).await;

        rig.dispatch(1, 13, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
        let reply: serde_json::Value = serde_json::from_slice(&rig.next().await.body).unwrap();
        assert_eq!(reply["result"]["view"], updated["view"]);
        let row = &reply["result"]["credentials"][0];
        assert_eq!(row["resource"], after);
        assert_eq!(row["hosts"], json!(["server.example.test"]));
        assert_eq!(row["auth_method"], "oauth");
        assert_eq!(row["provider"], "mcp");

        let mut sample = reply;
        // The row incarnation and digest depend on the randomly assigned store identity.
        sample["result"]["credentials"][0]["incarnation"] = json!("0".repeat(32));
        sample["result"]["view"] = json!("recorded-view");
        let bytes = serde_json::to_string_pretty(&sample).unwrap() + "\n";
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors/list-scoped-mcp-v1.json");
        if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);

        rig.store.remove_audited(id, AuditCtx::admin(AuditOp::Remove)).unwrap();
        let removed = rig.notice(1, 11, 4).await;
        assert_ne!(empty["view"], created["view"]);
        assert_ne!(created["view"], updated["view"]);
        assert_eq!(empty["view"], removed["view"]);
        assert_eq!(empty["keys"], updated["keys"]);
    }

    #[tokio::test]
    async fn watch_scoped_registry_hosts_change_emits_through_committed_write() {
        let mut rig = Rig::new();
        let settings = |host: &str| credentials_core::store::RegisteredProviderSettings {
            hosts: vec![host.into()],
            auth_header: Some("x-api-key".into()),
            auth_scheme: Some("raw".into()),
            fusiform_provider_id: None,
        };
        assert!(rig
            .store
            .set_registered_provider_settings_audited(
                "active",
                &[],
                &[],
                Some(&settings("api.example.com")),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap());
        rig.grant("watcher", "apikey:active");
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        let version = rig.store.meta("apikey:active").unwrap().record_version;
        assert!(rig
            .store
            .set_registered_provider_settings_audited(
                "active",
                &[],
                &[],
                Some(&settings("other.example.com")),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap());
        let changed = rig.notice(1, 11, 2).await;
        assert_ne!(initial["view"], changed["view"]);
        assert_eq!(initial["keys"], changed["keys"]);
        assert_eq!(initial["epoch"], changed["epoch"]);
        assert_eq!(
            rig.store.meta("apikey:active").unwrap().record_version,
            version,
        );
    }

    #[tokio::test]
    async fn watch_scoped_condition_link_replacement_notifies_only_connectors() {
        use credentials_core::store::{AuthEventPrincipal, ConditionReport};

        let mut rig = Rig::new();
        let id = "oauth:antigravity:watch";
        rig.store
            .create(id, &oauth_record_with_adapter("antigravity"))
            .unwrap();
        rig.grant("condition-list", id);
        rig.bind(1, reserved("condition-list"));
        rig.bind(2, reserved("cingulate"));
        routed_json(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        let mut completed = rig.surface.watches.completed.subscribe();
        rig.open(1, 1, json!({})).await;
        let base = rig.notice(1, 1, 1).await;
        rig.dispatch(2, 2, FrameType::Request, "connectors.watch", json!({}))
            .await;
        let initial_connector = rig.next().await;
        assert_eq!(initial_connector.header.ty, FrameType::StreamData);
        assert_eq!(initial_connector.header.corr, 2);
        let initial_connector: serde_json::Value =
            serde_json::from_slice(&initial_connector.body).unwrap();
        assert_eq!(initial_connector["seq"], 1);

        let incarnation = rig.store.credential_incarnation(id).unwrap();
        let report = |store: &EncryptedStore, link| {
            assert!(store
                .report_condition_in_incarnation(
                    id,
                    1,
                    &incarnation,
                    ConditionReport {
                        reason: "provider_verification_required",
                        provider_status: 403,
                        action_url: Some(link)
                    },
                    AuditCtx::route_admin(AuditOp::ReportCondition, "condition-reporter"),
                    AuthEventPrincipal::Reserved("condition-reporter"),
                )
                .unwrap());
        };
        async fn wait_for_snapshots(completed: &mut tokio::sync::watch::Receiver<u64>, count: u64) {
            tokio::time::timeout(
                Duration::from_secs(3),
                completed.wait_for(|seen| *seen >= count),
            )
            .await
            .unwrap()
            .unwrap();
        }
        let first_link = super::consumer_condition_tests::verification_link();
        wait_for_snapshots(&mut completed, 2).await;
        report(&rig.store, first_link.as_str());
        wait_for_snapshots(&mut completed, 4).await;
        let mut notices = std::collections::BTreeMap::new();
        while let Ok(frame) = rig.rx.try_recv() {
            assert_eq!(frame.header.ty, FrameType::StreamData);
            let notice: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(notice["seq"], 2);
            assert!(notices.insert(frame.header.corr, notice).is_none());
        }
        assert_eq!(notices.len(), 2);
        assert_ne!(notices[&1]["view"], base["view"]);
        assert_eq!(notices[&1]["keys"], base["keys"]);
        assert_eq!(notices[&1].as_object().unwrap().len(), 5);
        assert_ne!(notices[&2]["version"], initial_connector["version"]);
        let before = routed_reply(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;

        let next_link = format!("{first_link}&next=1");
        report(&rig.store, next_link.as_str());
        wait_for_snapshots(&mut completed, 6).await;
        let frame = rig.rx.try_recv().unwrap();
        assert_eq!(frame.header.ty, FrameType::StreamData);
        assert_eq!(frame.header.corr, 2);
        let notice: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(notice["seq"], 3);
        assert_eq!(notice.as_object().unwrap().len(), 4);
        assert_ne!(notice["version"], notices[&2]["version"]);
        assert!(
            rig.rx.try_recv().is_err(),
            "link-only change sent a scoped notice"
        );
        assert_eq!(
            routed_reply(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await,
            before
        );
        let list = routed_json(&rig.surface, &rig.admin, 2, "connectors.list", json!({})).await;
        assert_eq!(notice["version"], list["result"]["version"]);
        assert_eq!(
            list["result"]["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap()["condition"]["action_url"],
            next_link
        );
    }

    const LONG_LIVED_ID: &str = "oauth:anthropic:plan-watch";

    fn create_long_lived_login(rig: &Rig) {
        let mut record = oauth_record_with_adapter("anthropic");
        record.oauth.as_mut().unwrap().refresh_token = String::new().into();
        rig.store.create(LONG_LIVED_ID, &record).unwrap();
    }

    fn write_detected_max_plan(store: &EncryptedStore) {
        let probe = store.long_lived_plan_probe(LONG_LIVED_ID).unwrap().unwrap();
        let plan = credentials_core::plan_detection::DetectedPlan::observed(
            Some("default_claude_max_5x".into()),
            Some("max_5x"),
        );
        assert!(store.commit_long_lived_plan(probe, plan).unwrap());
    }

    #[tokio::test]
    async fn long_lived_plan_rewrite_updates_both_watch_views() {
        let mut rig = Rig::new();
        create_long_lived_login(&rig);
        rig.grant("plan-watcher", LONG_LIVED_ID);
        rig.bind(1, reserved("plan-watcher"));
        rig.bind(2, reserved("cingulate"));

        rig.open(1, 1, json!({})).await;
        let before_scoped = rig.notice(1, 1, 1).await;
        rig.dispatch(2, 2, FrameType::Request, "connectors.watch", json!({})).await;
        let before_connectors = rig.next().await;
        assert_eq!(before_connectors.header.ty, FrameType::StreamData);
        let before_connectors: serde_json::Value = serde_json::from_slice(&before_connectors.body).unwrap();
        assert_eq!(before_connectors["seq"], 1);

        write_detected_max_plan(&rig.store);
        let mut notices = std::collections::BTreeMap::new();
        for _ in 0..2 {
            let frame = rig.next().await;
            assert_eq!(frame.header.ty, FrameType::StreamData);
            let notice: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(notice["seq"], 2);
            assert!(notices.insert(frame.header.corr, notice).is_none());
        }
        assert_ne!(notices[&1]["view"], before_scoped["view"]);
        assert_eq!(notices[&1]["keys"], before_scoped["keys"]);
        assert_ne!(notices[&2]["version"], before_connectors["version"]);

        let scoped = routed_json(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        let row = &scoped["result"]["credentials"][0];
        assert_eq!(row["id"], LONG_LIVED_ID);
        assert_eq!(row["plan_tier"], "max_5x");
        let connectors = routed_json(&rig.surface, &rig.admin, 2, "connectors.list", json!({})).await;
        assert_eq!(connectors["result"]["version"], notices[&2]["version"]);
        let row = connectors["result"]["rows"].as_array().unwrap().iter()
            .find(|row| row["id"] == LONG_LIVED_ID).unwrap();
        assert_eq!(row["plan"], json!({"tier":"max_5x","source":"detected","name":"Max 5x"}));
    }

    #[tokio::test]
    async fn long_lived_plan_rewrite_preserves_pending_report_and_fences_old_versions() {
        for report_before_write in [true, false] {
            let rig = Rig::new();
            create_long_lived_login(&rig);
            grant_for(&rig.store, "plan-reader", LONG_LIVED_ID, GrantOperation::Read);
            rig.bind(1, reserved("plan-reader"));
            let report = |version| routed_json(
                &rig.surface, &rig.admin, 1, OP_REPORT_AUTH_FAILURE,
                json!({"credential_id":LONG_LIVED_ID,"record_version":version,"provider_status":401}),
            );

            if report_before_write {
                assert_eq!(report(1).await["result"]["accepted"], true);
                assert!(rig.store.meta(LONG_LIVED_ID).unwrap().stale_pending);
            }
            write_detected_max_plan(&rig.store);
            let meta = rig.store.meta(LONG_LIVED_ID).unwrap();
            assert_eq!(meta.record_version, 2);
            assert_eq!(meta.state, credentials_core::store::RecordState::Active);
            assert_eq!(meta.stale_pending, report_before_write);
            if !report_before_write {
                assert_eq!(report(1).await["result"]["accepted"], true);
                assert!(!rig.store.meta(LONG_LIVED_ID).unwrap().stale_pending);
                assert_eq!(report(2).await["result"]["accepted"], true);
                assert!(rig.store.meta(LONG_LIVED_ID).unwrap().stale_pending);
            }
            let next_read = routed_json(
                &rig.surface, &rig.admin, 1, OP_GET_SCOPED, json!({"credential_id":LONG_LIVED_ID}),
            ).await;
            assert_eq!(next_read["result"]["error"]["code"], "needs_reauth");
            assert_eq!(rig.store.meta(LONG_LIVED_ID).unwrap().state, credentials_core::store::RecordState::NeedsReauth);
        }
    }

    #[tokio::test]
    async fn watch_scoped_static_replacement_of_api_key_moves_view() {
        // The stored kind, not the id, identifies an API key.
        let id = "opaque:scoped-watch-key";
        let rig = Rig::new();
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"old-key".to_vec(), None);
        rig.store.create(id, &record).unwrap();
        assert_static_replacements_move_view(rig, id, "apikey", record).await;
    }

    #[tokio::test]
    async fn watch_scoped_static_replacement_of_gateway_key_moves_view() {
        let id = "apikey:anthropic-gw-acme";
        let rig = Rig::new();
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"old-key".to_vec(), None);
        rig.store
            .gateway_create_audited(
                id,
                &record,
                &credentials_core::GatewaySettings {
                    base_url: "http://[::1]:4000/v1".into(),
                    auth: credentials_core::GatewayAuth {
                        header: "authorization".into(),
                        scheme: "bearer".into(),
                    },
                    headers: Vec::new(),
                },
                &["anthropic-gw-acme".into()],
                AuditCtx::admin(AuditOp::Put),
                credentials_core::admin_approval::ApprovalGuard::EXEMPT,
            )
            .unwrap();
        assert_static_replacements_move_view(rig, id, "gateway", record).await;
    }

    async fn assert_static_replacements_move_view(
        mut rig: Rig,
        id: &str,
        method: &str,
        mut record: VaultRecord,
    ) {
        async fn list(rig: &Rig, channel: u16) -> serde_json::Value {
            scoped_route_request(&rig.surface, &rig.admin, channel, OP_LIST_SCOPED, json!({}))
                .await["result"]
                .clone()
        }
        async fn wait_for_snapshots(completed: &mut tokio::sync::watch::Receiver<u64>, count: u64) {
            tokio::time::timeout(Duration::from_secs(3), completed.wait_for(|done| *done >= count))
                .await
                .expect("both watches recompute")
                .unwrap();
        }

        rig.grant("watcher", id);
        rig.grant("other", "apikey:dead");
        rig.bind(1, reserved("watcher"));
        rig.bind(2, reserved("other"));
        let mut completed = rig.surface.watches.completed.subscribe();
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        rig.open(2, 22, json!({})).await;
        let other_notice = rig.notice(2, 22, 1).await;
        wait_for_snapshots(&mut completed, 2).await;
        let other_before = list(&rig, 2).await;
        assert_eq!(other_notice["view"], other_before["view"]);
        assert_eq!(other_before["credentials"][0]["id"], "apikey:dead");
        let mut expected = list(&rig, 1).await;
        assert_eq!(expected["view"], initial["view"]);
        assert_eq!(expected["credentials"].as_array().unwrap().len(), 1);
        assert_eq!(expected["credentials"][0]["id"], id);
        assert_eq!(expected["credentials"][0]["auth_method"], method);
        assert_eq!(expected["credentials"][0]["operations"], json!(["list"]));
        assert_eq!(expected["credentials"][0]["record_version"], 1);

        // Write the new payload, then write the same record again. The version is the
        // only listed field that should change, and both writes must wake the watch.
        record.payload = b"new-key".to_vec().into();
        for version in 2..=3 {
            rig.store
                .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
            let changed = rig.notice(1, 11, version).await;
            assert_ne!(expected["view"], changed["view"]);
            assert_eq!(initial["keys"], changed["keys"]);
            expected["view"] = changed["view"].clone();
            expected["credentials"][0]["record_version"] = json!(version);
            assert_eq!(list(&rig, 1).await, expected);

            wait_for_snapshots(&mut completed, 2 * version).await;
            assert!(rig.rx.try_recv().is_err(), "unexpected notice for another caller");
            assert_eq!(list(&rig, 2).await, other_before);
        }
    }

    #[tokio::test]
    async fn watch_scoped_token_refresh_is_quiet() {
        let mut rig = Rig::new();
        let record = roster_oauth_record();
        rig.store.create("oauth:watch-refresh", &record).unwrap();
        rig.store
            .set_plan_since_audited(
                "oauth:watch-refresh",
                Some("pro"),
                Some(1),
                AuditCtx::admin(AuditOp::SetPlan),
            )
            .unwrap();
        rig.grant("watcher", "oauth:watch-refresh");
        rig.bind(1, reserved("watcher"));
        let mut completed = rig.surface.watches.completed.subscribe();
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        completed.changed().await.unwrap();
        let list = || {
            rig.surface
                .list_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(Some(reserved("watcher"))),
                    &ListScopedParams { enrollment_token: None },
                )
                .unwrap()
        };
        let mut listing = list();
        assert_eq!(listing.credentials.len(), 1);
        assert_eq!(initial["view"], listing.view);
        // Compare with the same view input except for the receiving host fact.
        listing.credentials[0].hosts = Some(vec!["api.anthropic.com".into()]);
        assert_eq!(
            initial["view"],
            crate::read_surface::list_scoped_view(&listing.credentials, &listing.grant_tuples),
        );
        listing.credentials[0].hosts = None;
        assert_ne!(
            initial["view"],
            crate::read_surface::list_scoped_view(&listing.credentials, &listing.grant_tuples),
        );
        let mut refreshed = record.clone();
        refreshed.payload = b"fresh-token".to_vec().into();
        rig.store
            .commit_refresh("oauth:watch-refresh", 1, &rig.store.credential_incarnation("oauth:watch-refresh").unwrap(), &refreshed, None)
            .unwrap();
        assert_eq!(
            rig.store
                .meta("oauth:watch-refresh")
                .unwrap()
                .record_version,
            2
        );
        assert_eq!(initial["view"], list().view);
        completed.changed().await.unwrap();
        assert!(rig.rx.try_recv().is_err(), "refresh published a notice");
        rig.dispatch(1, 11, FrameType::Cancel, "", json!({})).await;
        assert_cancelled_watch(&rig.next().await, 1, 1, 11);
        rig.open(1, 12, json!({})).await;
        assert_eq!(initial, rig.notice(1, 12, 1).await);
    }

    /// A ChatGPT token refresh that newly names the person moves the listed `person_id`,
    /// so it must move the caller's view and wake an open watch, unlike a refresh that
    /// changes only the token.
    #[tokio::test]
    async fn watch_scoped_chatgpt_refresh_that_names_the_person_moves_view() {
        const ID: &str = "chatgpt:openai";
        const PERSON: &str = "person-synthetic-refreshed";
        let mut rig = Rig::new();
        rig.store.create(ID, &chatgpt_person_record(None)).unwrap();
        rig.grant("watcher", ID);
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        let before =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert!(before["result"]["credentials"][0].get("person_id").is_none());
        assert_eq!(before["result"]["view"], initial["view"]);

        let incarnation = rig.store.credential_incarnation(ID).unwrap();
        rig.store
            .commit_refresh(ID, 1, &incarnation, &chatgpt_person_record(Some(PERSON)), None)
            .unwrap();
        assert_eq!(rig.store.meta(ID).unwrap().record_version, 2);
        let changed = rig.notice(1, 11, 2).await;
        assert_ne!(changed["view"], initial["view"]);
        let after =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(after["result"]["credentials"][0]["person_id"], PERSON);
        assert_eq!(after["result"]["view"], changed["view"]);
    }

    /// A shared login copy that gains `person_id` from a newer snapshot of its home's
    /// shared-login list moves the caller's view and wakes an open watch.
    #[tokio::test]
    async fn watch_scoped_shared_copy_gaining_a_person_moves_view() {
        use credentials_core::federation::{
            RemoteHomeState, RemoteHomeSuccess, RemoteRecordWrite, RemoteWatchApplyMode,
            RemoteWatchRow,
        };
        const PERSON: &str = "person-synthetic-shared-copy";
        let mut rig = Rig::new();
        let home = "fed-computer:aa11bb22cc33dd44ee55ff6600112233";
        let mut row = RemoteWatchRow {
            credential_id: "chatgpt:openai:shared".into(),
            state: RemoteHomeState::Active,
            refresh_adapter: Some("openai".into()),
            identity: credentials_core::record::RecordIdentity {
                account_id: Some("workspace-synthetic-shared".into()),
                ..Default::default()
            },
            categories: Vec::new(),
            provider_ids: Some(Vec::new()),
            detected_plan: None,
            home_version: 1,
            condition: None,
            resource: None,
        };
        let store = rig.store.clone();
        let apply = |row: &RemoteWatchRow| {
            store
                .remote_watch_apply_audited(
                    home,
                    "pair",
                    std::slice::from_ref(row),
                    RemoteWatchApplyMode::Full,
                    &[],
                )
                .unwrap()
        };
        assert_eq!(apply(&row).inserted, 1);
        rig.grant("watcher", &row.credential_id);
        rig.bind(1, reserved("watcher"));
        let mut completed = rig.surface.watches.completed.subscribe();
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        let before =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert!(before["result"]["credentials"][0].get("person_id").is_none());
        assert_eq!(before["result"]["view"], initial["view"]);

        row.identity.person_id = Some(PERSON.into());
        assert_eq!(apply(&row).updated, 1);
        let changed = rig.notice(1, 11, 2).await;
        assert_ne!(changed["view"], initial["view"]);
        let after =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(after["result"]["credentials"][0]["person_id"], PERSON);
        assert_eq!(after["result"]["view"], changed["view"]);

        // A token reply that only advances the shared login's record version must not
        // wake the receiving vault's watch.
        let incarnation = after["result"]["credentials"][0]["incarnation"]
            .as_str()
            .unwrap();
        assert_eq!(
            store
                .remote_record_apply_success(
                    &row.credential_id,
                    incarnation,
                    &RemoteHomeSuccess {
                        home_version: 2,
                        refresh_adapter: row.refresh_adapter.clone(),
                        detected_plan: None,
                        identity: credentials_core::record::RecordIdentity {
                            person_id: None,
                            ..row.identity.clone()
                        },
                        recheck_pending: false,
                    },
                )
                .unwrap(),
            RemoteRecordWrite::Changed
        );
        tokio::time::timeout(Duration::from_secs(3), completed.wait_for(|count| *count >= 3))
            .await
            .expect("watch recomputes after home version update")
            .unwrap();
        let newer =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(newer["result"]["credentials"][0]["record_version"], 2);
        assert_eq!(newer["result"]["view"], changed["view"]);
        assert!(rig.rx.try_recv().is_err(), "home version published a notice");
    }

    /// A copy of a login for a server added by address finds its app through that address,
    /// so learning, changing or losing it moves the view and wakes an open watch.
    #[tokio::test]
    async fn watch_scoped_shared_copy_address_changes_each_move_the_view() {
        use credentials_core::federation::{RemoteHomeState, RemoteWatchApplyMode, RemoteWatchRow};
        let mut rig = Rig::new();
        let mut row = RemoteWatchRow {
            credential_id: "oauth:mcp:shared".into(),
            state: RemoteHomeState::Active,
            refresh_adapter: Some("mcp".into()),
            identity: Default::default(),
            categories: Vec::new(),
            provider_ids: Some(Vec::new()),
            detected_plan: None,
            home_version: 1,
            condition: None,
            resource: None,
        };
        let store = rig.store.clone();
        let apply = |row: &RemoteWatchRow| {
            store
                .remote_watch_apply_audited(
                    "fed-computer:aa11bb22cc33dd44ee55ff6600112233",
                    "pair",
                    std::slice::from_ref(row),
                    RemoteWatchApplyMode::Full,
                    &[],
                )
                .unwrap()
        };
        assert_eq!(apply(&row).inserted, 1);
        rig.grant("watcher", &row.credential_id);
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let mut view = rig.notice(1, 11, 1).await["view"].clone();
        let steps = [
            Some("https://server.example.test/team/mcp"),
            Some("https://server.example.test/other/mcp"),
            None,
        ];
        for (seq, address) in (2..).zip(steps) {
            row.resource = address.map(str::to_owned);
            assert_eq!(apply(&row).updated, 1);
            let changed = rig.notice(1, 11, seq).await;
            assert_ne!(changed["view"], view, "{address:?}");
            let listing =
                scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
            let listed = &listing["result"]["credentials"][0];
            assert_eq!(listed.get("resource").and_then(|v| v.as_str()), address);
            assert_eq!(
                listed.get("hosts").cloned(),
                address.map(|_| json!(["server.example.test"]))
            );
            assert_eq!(listing["result"]["view"], changed["view"]);
            view = changed["view"].clone();
        }
    }

    /// Callosum re-reads the transfer key to announce it only when its watch's held-key
    /// digest moves, so granting it the key must move that digest. Any other watcher's
    /// digest stays blind to the transfer key.
    #[tokio::test]
    async fn bus_purpose_keys_need_exact_grants_in_inventory_and_watch() {
        let rig = Rig::new();
        let id = credentials_core::signing::BUS_SIGNING_KEY_IDS[0];
        rig.store.create(id, &VaultRecord::new_static(CredentialKind::SigningKey, "test",
            test_ed25519_pem().into_bytes(), None)).unwrap();
        rig.store.set_categories_audited(id, SetCategoryMode::Set, &["bus-purpose".into()],
            AuditCtx::admin(AuditOp::SetCategory)).unwrap();
        rig.store.create_read_grant_audited("reserved", "ckbus", SelectorKind::Category, "bus-purpose",
            GrantOperation::Sign, AuditCtx::admin(AuditOp::GrantCreate)).unwrap();
        let caller = federation::ingress::ScopedCaller::hand_only(Some(reserved("ckbus")));
        let params = read_surface::ListScopedParams { enrollment_token: None };
        assert!(!rig.store.evaluate_scoped_coverage("reserved", "ckbus", id, GrantOperation::Sign,
            &credentials_core::store::DeclaredGrantSet::empty()).unwrap().covered);
        let before = rig.surface.watch_scoped(&caller, &params).unwrap();
        assert!(rig.surface.list_scoped(&caller, &params).unwrap().credentials.is_empty());
        grant_for(&rig.store, "ckbus", id, GrantOperation::Read);
        let listing = rig.surface.list_scoped(&caller, &params).unwrap();
        let row = serde_json::to_value(&listing.credentials[0]).unwrap();
        assert_eq!(row["operations"], json!(["read"]));
        assert_ne!(before.1, rig.surface.watch_scoped(&caller, &params).unwrap().1);
    }

    #[tokio::test]
    async fn the_transfer_key_moves_callosums_keys_and_no_one_elses() {
        use credentials_core::federation::VAULT_TRANSFER_ID;
        let mut rig = Rig::new();
        let pem = credentials_core::kem::generate_key().expect("transfer key");
        rig.store
            .create_audited(
                VAULT_TRANSFER_ID,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    pem.into_bytes(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("transfer init");
        rig.bind(1, reserved("callosum"));
        rig.bind(2, reserved("broca"));
        rig.open(1, 11, json!({})).await;
        let callosum_before = rig.notice(1, 11, 1).await;
        rig.open(2, 21, json!({})).await;
        let broca_before = rig.notice(2, 21, 1).await;

        grant_for(
            &rig.store,
            "callosum",
            VAULT_TRANSFER_ID,
            GrantOperation::Read,
        );
        // The view moves too, because callosum's grant list gained a row. The held-key
        // digest is what callosum acts on, so that digest must move.
        let callosum_after = rig.notice(1, 11, 2).await;
        assert_ne!(callosum_before["keys"], callosum_after["keys"]);
        rig.quiet().await;
        assert_eq!(broca_before["seq"], 1);
    }

    #[tokio::test]
    async fn watch_scoped_identical_signing_replacement_moves_keys() {
        let mut rig = Rig::new();
        // The id deliberately does not advertise the kind: keys follow the sealed
        // record kind, not a naming convention. Sign-only grants withhold identity.
        let record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "test",
            test_ed25519_pem().into_bytes(),
            None,
        );
        let id = "apikey:not-a-token";
        rig.store.create(id, &record).unwrap();
        grant_for(&rig.store, "watcher", id, GrantOperation::Sign);
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        rig.store
            .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
            .unwrap();
        let changed = rig.notice(1, 11, 2).await;
        assert_eq!(initial["view"], changed["view"]);
        assert_ne!(initial["keys"], changed["keys"]);
        rig.quiet().await;
    }

    #[tokio::test]
    async fn watch_scoped_burst_coalesces() {
        let mut rig = Rig::new();
        rig.grant("watcher", "apikey:active");
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        rig.store
            .set_categories_audited(
                "apikey:active",
                SetCategoryMode::Add,
                &["watch-test".into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        // Leave time for a watcher to run between commits. Without its 250 ms
        // coalescing window, it would publish the intermediate category-only view.
        tokio::time::sleep(Duration::from_millis(75)).await;
        rig.store
            .set_plan_audited(
                "apikey:active",
                Some("pro"),
                AuditCtx::admin(AuditOp::SetPlan),
            )
            .unwrap();
        let changed = rig.notice(1, 11, 2).await;
        assert_ne!(initial["view"], changed["view"]);
        let listing =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(changed["view"], listing["result"]["view"]);
        rig.quiet().await;
    }

    #[tokio::test]
    async fn watch_scoped_only_visible_caller_is_notified() {
        let mut rig = Rig::new();
        rig.grant("first", "apikey:active");
        rig.grant("second", "apikey:dead");
        rig.bind(1, reserved("first"));
        rig.bind(2, reserved("second"));
        rig.open(1, 11, json!({})).await;
        let first = rig.notice(1, 11, 1).await;
        rig.open(2, 22, json!({})).await;
        let second = rig.notice(2, 22, 1).await;
        assert_ne!(first["view"], second["view"]);
        assert_eq!(first["epoch"], second["epoch"]);
        rig.store.invalidate("apikey:active").unwrap();
        rig.notice(1, 11, 2).await;
        rig.quiet().await;
    }

    #[tokio::test]
    async fn watch_scoped_refusal_matches_list_bytes() {
        let mut rig = Rig::new();
        rig.bind(1, subc_protocol::Principal::Direct);
        for params in [json!({}), json!({"enrollment_token":"invalid"})] {
            rig.dispatch(1, 10, FrameType::Request, OP_LIST_SCOPED, params.clone())
                .await;
            let listing = rig.next().await;
            assert_eq!(listing.header.ty, FrameType::Response);
            assert_scoped_not_found(&serde_json::from_slice(&listing.body).unwrap());
            rig.open(1, 11, params).await;
            let refusal = rig.next().await;
            assert_eq!(refusal.header.ty, FrameType::Response);
            assert_eq!(refusal.body, listing.body);
        }
    }

    #[tokio::test]
    async fn an_enrollment_token_never_inherits_a_replacement_enrollments_grants() {
        for method in [OP_GET_SCOPED, OP_LIST_SCOPED, OP_WATCH_SCOPED] {
            let mut rig = Rig::new();
            let secret = "a1".repeat(32);
            let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
            let request = rig.store.propose_enrollment("watcher", &hash).unwrap();
            rig.store.approve_enrollment(&request.request_id, "watcher", "test").unwrap();
            let credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } =
                rig.store.poll_enrollment(&request.request_id, &secret).unwrap() else { panic!("approved") };
            let replacement = "b2".repeat(32);
            let replacement_hash = credentials_core::enrollment::enrollment_secret_hash(&replacement).unwrap();
            let db = rig.db_path.clone();
            rig.surface.set_incarnation_hook("before-enrollment-admission", move || {
                let writer = rusqlite::Connection::open(db).unwrap();
                let tx = writer.unchecked_transaction().unwrap();
                tx.execute("UPDATE enrolled_consumers SET revoked_at_ms=1 WHERE name='watcher'", []).unwrap();
                tx.execute(
                    "INSERT INTO enrolled_consumers (enrollment_id,name,token_hash,approved_at_ms,approved_by) \
                     VALUES ('replacement','watcher',?1,2,'test')", [&replacement_hash],
                ).unwrap();
                tx.execute(
                    "INSERT INTO read_grants (principal_kind,principal_id,selector_kind,selector,operation,created_at_ms) \
                     VALUES ('enrolled','watcher','exact','apikey:active','read',2)", [],
                ).unwrap();
                tx.commit().unwrap();
            });
            rig.bind(1, reserved("ambient"));
            rig.grant("ambient", "apikey:active");
            let params = if method == OP_GET_SCOPED {
                json!({"enrollment_token":token, "credential_id":"apikey:active"})
            } else {
                json!({"enrollment_token":token})
            };
            rig.dispatch(1, 11, FrameType::Request, method, params).await;
            let reply = rig.next().await;
            assert_eq!(reply.header.ty, FrameType::Response, "{method}");
            let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(body["result"]["error"]["code"], "not_found", "{method}");

            let valid = scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED,
                json!({"enrollment_token":replacement})).await;
            assert_eq!(valid["result"]["credentials"][0]["id"], "apikey:active");
        }
    }

    #[tokio::test]
    async fn watch_scoped_enrollment_revocation_ends_with_refusal_response() {
        let mut rig = Rig::new();
        let secret = "a1".repeat(32);
        let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
        let request = rig.store.propose_enrollment("watcher", &hash).unwrap();
        rig.store
            .approve_enrollment(&request.request_id, "watcher", "test")
            .unwrap();
        let credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } = rig
            .store
            .poll_enrollment(&request.request_id, &secret)
            .unwrap()
        else {
            panic!("approved");
        };
        rig.store
            .create_read_grant_audited(
                "enrolled",
                "watcher",
                SelectorKind::Exact,
                "apikey:active",
                GrantOperation::List,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        // The ambient principal is valid but has different grants. Token precedence
        // must remain in force both at open and after the enrollment is revoked.
        rig.bind(1, reserved("ambient"));
        rig.grant("ambient", "apikey:dead");
        let params = json!({"enrollment_token":token});
        rig.open(1, 11, params.clone()).await;
        let initial = rig.notice(1, 11, 1).await;
        let listing =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, params.clone()).await;
        assert_eq!(initial["view"], listing["result"]["view"]);
        rig.store.revoke_enrollment("watcher", "test").unwrap();
        let refusal = rig.next().await;
        assert_eq!(refusal.header.ty, FrameType::Response);
        assert_eq!(refusal.header.corr, 11);
        rig.dispatch(1, 12, FrameType::Request, OP_LIST_SCOPED, params)
            .await;
        assert_eq!(refusal.body, rig.next().await.body);
        assert_scoped_not_found(&serde_json::from_slice(&refusal.body).unwrap());
        rig.quiet().await;
    }

    #[tokio::test]
    async fn github_app_companion_is_not_found_through_grants_and_old_handles() {
        use credentials_core::store::StoreOpError;

        const ID: &str = "opaque:github-app-webhook:protected";
        let mut rig = Rig::new();
        rig.store.put_legacy_github_app_companion_for_tests(
            ID,
            &VaultRecord::new_static(CredentialKind::Opaque, "test", b"hidden".to_vec(), None),
        ).unwrap();
        rig.store.set_categories_audited(
            ID, SetCategoryMode::Add, &["watch-test".into()], AuditCtx::admin(AuditOp::SetCategory),
        ).unwrap();
        for operation in [GrantOperation::Read, GrantOperation::List, GrantOperation::Sign] {
            for selector_kind in [SelectorKind::Exact, SelectorKind::Category] {
                assert!(matches!(rig.store.create_read_grant_audited(
                    "reserved", "app-reader", selector_kind, ID, operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                ), Err(StoreOpError::NotFound)));
            }
            rig.store.create_read_grant_audited(
                "reserved", "app-reader", SelectorKind::Category, "watch-test", operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            ).unwrap();
        }
        let handle = credentials_core::store::mint_handle().unwrap();
        {
            let conn = rusqlite::Connection::open(&rig.db_path).unwrap();
            conn.execute(
                "INSERT INTO handles (handle_hash, credential_id, created_at_ms, revoked) VALUES (?1, ?2, 0, 0)",
                rusqlite::params![handle.hash, ID],
            ).unwrap();
        }
        rig.bind(1, reserved("app-reader"));
        for (method, params) in [
            (OP_GET_SCOPED, json!({"credential_id":ID})),
            (OP_GET, json!({"handle":handle.raw})),
            (OP_SIGN, json!({"credential_id":ID,"payload_b64":"eA=="})),
            (OP_SIGN, json!({"handle":handle.raw,"payload_b64":"eA=="})),
        ] {
            rig.dispatch(1, 61, FrameType::Request, method, params).await;
            let frame = rig.next().await;
            assert_scoped_not_found(&serde_json::from_slice(&frame.body).unwrap());
        }
        rig.dispatch(1, 62, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
        let listing: serde_json::Value = serde_json::from_slice(&rig.next().await.body).unwrap();
        assert_eq!(listing["result"]["credentials"], json!([]));
        assert!(!rig.store.list_meta().unwrap().iter().any(|(id, _)| id == ID));
        assert!(!credentials_core::store::list_meta_read_only(&rig.db_path).unwrap().iter().any(|(id, _)| id == ID));
    }

    #[tokio::test]
    async fn watch_scoped_initial_is_immediate_and_matches_list() {
        let mut rig = Rig::new();
        rig.grant("watcher", "apikey:active");
        rig.bind(1, reserved("watcher"));
        let listing =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        rig.open(1, 11, json!({})).await;
        let initial = tokio::time::timeout(Duration::from_millis(200), rig.notice(1, 11, 1))
            .await
            .expect("initial notice must not wait for the coalescing window");
        assert_eq!(initial["view"], listing["result"]["view"]);
        rig.dispatch(1, 11, FrameType::Cancel, "", json!({})).await;
        assert_cancelled_watch(&rig.next().await, 1, 1, 11);
        rig.store.invalidate("apikey:active").unwrap();
        rig.open(1, 12, json!({})).await;
        let reopened = rig.notice(1, 12, 1).await;
        assert_ne!(initial["view"], reopened["view"]);
        assert_eq!(initial["epoch"], reopened["epoch"]);
    }

    #[tokio::test]
    async fn watch_scoped_cancel_replies_once_and_drain_claims_normal_end() {
        let mut rig = Rig::new();
        for channel in [1, 2] {
            rig.bind(channel, reserved("watcher"));
            rig.open(channel, 11, json!({})).await;
            rig.notice(channel, 11, 1).await;
        }
        let mut exits = rig.surface.watches.exited.subscribe();
        rig.dispatch(1, 11, FrameType::Cancel, "", json!({})).await;
        rig.dispatch(1, 11, FrameType::Cancel, "", json!({})).await;
        exits.wait_for(|count| *count == 1).await.unwrap();
        assert_cancelled_watch(&rig.rx.try_recv().expect("CANCEL terminal"), 1, 1, 11);
        assert!(rig.rx.try_recv().is_err());

        // begin_finish claims the stream synchronously, before waiting for its terminal.
        let drain = rig.surface.watches.begin_finish();
        rig.dispatch(2, 11, FrameType::Cancel, "", json!({})).await;
        drain.await;
        let end = rig.rx.try_recv().expect("drain terminal");
        assert_eq!(
            (end.header.ty, end.header.channel, end.header.epoch, end.header.corr),
            (FrameType::StreamEnd, 2, 1, 11)
        );
        rig.dispatch(2, 11, FrameType::Cancel, "", json!({})).await;
        assert!(rig.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn watch_scoped_cap_cancel_and_route_close() {
        const LAST: u16 = 512;
        assert_eq!(crate::watch_scoped::MAX_WATCHES, usize::from(LAST));
        let mut rig = Rig::new();
        // What a caller without any right to watch hears.
        let unknown = json!({"enrollment_token":"not a token"});
        rig.bind(1, reserved("watcher"));
        rig.open(1, 1, unknown).await;
        let unauthorized = rig.next().await;
        assert_eq!(unauthorized.header.ty, FrameType::Response);
        assert_scoped_not_found(&serde_json::from_slice(&unauthorized.body).unwrap());
        let refused = |rig: &Rig| rig.surface.watches.refused_for_room();
        assert_eq!(refused(&rig), 0);

        for channel in 1..=LAST {
            rig.bind(channel, reserved("watcher"));
            rig.open(channel, u64::from(channel), json!({})).await;
            rig.notice(channel, u64::from(channel), 1).await;
        }
        assert_eq!(refused(&rig), 0);
        let beyond = LAST + 1;
        let corr = u64::from(beyond);
        rig.bind(beyond, reserved("watcher"));
        rig.open(beyond, corr, json!({})).await;
        let refusal = rig.next().await;
        assert_eq!(refusal.header.ty, FrameType::Response);
        assert_eq!(refusal.header.channel, beyond);
        assert_eq!(refusal.body, unauthorized.body);
        assert_eq!(refused(&rig), 1);
        rig.dispatch(1, 999, FrameType::Cancel, "", json!({})).await;
        rig.open(beyond, corr, json!({})).await;
        assert_eq!(rig.next().await.body, unauthorized.body);
        assert_eq!(refused(&rig), 2);
        // A route that has a place can replace its own watch.
        rig.open(3, 1_003, json!({})).await;
        let mut frames = [rig.next().await, rig.next().await];
        frames.sort_by_key(|frame| frame.header.corr);
        assert_eq!(frames[0].header.ty, FrameType::StreamEnd);
        assert_eq!(frames[1].header.ty, FrameType::StreamData);

        rig.dispatch(1, 1, FrameType::Cancel, "", json!({})).await;
        assert_cancelled_watch(&rig.next().await, 1, 1, 1);
        rig.open(beyond, corr, json!({})).await;
        rig.notice(beyond, corr, 1).await;
        rig.dispatch(2, 0, FrameType::Goodbye, "", json!({})).await;
        rig.bind(beyond + 1, reserved("watcher"));
        rig.open(beyond + 1, corr + 1, json!({})).await;
        rig.notice(beyond + 1, corr + 1, 1).await;

        // Only the operator's health report says how many found no room.
        let health = serde_json::to_value(health_report_with_usage(&rig.surface)).unwrap();
        assert_eq!(health["metrics"]["watchesRefusedForRoom"], 2);
    }

    #[tokio::test]
    async fn watch_scoped_replacement_ends_old_and_grant_loss_keeps_new_open() {
        let mut rig = Rig::new();
        rig.grant("watcher", "apikey:active");
        rig.bind(1, reserved("watcher"));
        rig.open(1, 11, json!({})).await;
        let initial = rig.notice(1, 11, 1).await;
        rig.open(1, 12, json!({})).await;
        let mut frames = [rig.next().await, rig.next().await];
        frames.sort_by_key(|frame| frame.header.corr);
        assert_eq!(frames[0].header.corr, 11);
        assert_eq!(frames[0].header.ty, FrameType::StreamEnd);
        assert_eq!(frames[1].header.corr, 12);
        assert_eq!(frames[1].header.ty, FrameType::StreamData);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&frames[1].body).unwrap()["seq"],
            1
        );
        rig.store
            .revoke_read_grant_audited(
                "reserved",
                "watcher",
                SelectorKind::Exact,
                "apikey:active",
                GrantOperation::List,
                AuditCtx::admin(AuditOp::GrantRevoke),
            )
            .unwrap();
        let empty = rig.notice(1, 12, 2).await;
        assert_ne!(empty["view"], initial["view"]);
        let listing =
            scoped_route_request(&rig.surface, &rig.admin, 1, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(listing["result"]["credentials"], json!([]));
        assert_eq!(empty["view"], listing["result"]["view"]);
        rig.quiet().await;
    }
}
