// The CKIOS Secrets page's pinned samples for the `secret.home` query.
//
// The phone app decodes these replies: the role answer that tells it which vault holds
// the account's secrets, the two refusals that stop it from using a vault that does not
// hold them, and the route error an ordinary principal gets for `secret.home`.
// This file generates
// `tests/vectors/secret-home-v2.json` from the daemon's own phone channel and route
// dispatch, and keeps it pinned: if the reply bytes change, the pinned file has to be
// regenerated deliberately with `CK_EMIT_SECRET_VECTORS=1`.
// The same switch records separate desktop vectors through the daemon's route handler.
//
// A phone route asks callosum for the pairing over an outbound client, and a test may not
// open one. So the phone channel's answer is produced by
// `secret_phone::serve_with_lookup`, the function the route calls, given a fixed
// paired-devices answer. `Rig::phone` then runs the same request through the real
// dispatcher, which with no client attached can only answer the transient
// `pairing_unavailable` before it looks at any role. The one case that is not a phone
// request at all (an ordinary principal's route) goes through the dispatcher alone.
//
// Included into the daemon's `tests` module, so each test's full name is
// `tests::<name>`, like the other contract tests here.

/// The CKIOS Secrets page vectors: real dispatch replies, pinned byte for byte.
mod secret_home_vectors {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::store::SecretHomeRole;
    use subc_protocol::peer::{OperatorApp, RouteBindPeer};

    /// This vault's own federation self id.
    const SELF_MEMBER: &str = "fed-computer:00000000000000000000000000000011";
    /// The computer that holds the secrets in the remote case. Deliberately not this
    /// vault's own id, so "remote" really means another computer.
    const HOME_MEMBER: &str = "fed-computer:00000000000000000000000000000021";
    /// The phone's fingerprint, as callosum lists it to the app.
    const PHONE_FP: &str = "00000000000000000000000000000031";
    const PHONE_CHANNEL: u16 = 210;
    const PRINCIPAL_CHANNEL: u16 = 211;
    const DESKTOP_CHANNEL: u16 = 212;
    const DESKTOP_APP: &str = "alfonso-desktop";

    /// The paired-devices answer callosum gives for [`PHONE_FP`].
    fn paired_devices() -> serde_json::Value {
        json!({"devices":[{"class":"phone","fingerprint":PHONE_FP,"pairing_id":"pair-home"}]})
    }

    #[tokio::test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn program_input_neither_forwards_from_a_remote_vault_nor_serves_a_member() {
        use crate::federation::ingress::{HomeAnswer, OP_SECRET_USE};
        let rig = Rig::new(162).await;
        rig.set_self(SELF_MEMBER);
        rig.set_home(Some(HOME_MEMBER));
        let call = json!({"name":"key","stamp":{},"target":{
            "use":"program_input", "program":"/opt/tools/archiver", "written":"/bin/archiver",
            "sha256":"a".repeat(64), "args":[], "workdir":"/work/example", "start_id":"0".repeat(32),
            "purpose":"save an archive", "expects":"an archive", "undoable":"no"
        }});
        let answer = rig.route(PRINCIPAL_CHANNEL, "secret.use", call.clone()).await;
        assert_eq!(result(&answer), json!({"error":{
            "code":"secret_home_elsewhere", "class":"permanent", "remedy_member":HOME_MEMBER
        }}));

        rig.set_home(Some(SELF_MEMBER));
        for sender in ["aft", "cerebellum"] {
            let params = json!({"sender":sender, "call":call});
            let answer = rig.admin.home().serve(HOME_MEMBER, OP_SECRET_USE, &params).await;
            if sender == "aft" {
                assert!(matches!(answer, HomeAnswer::InvalidParams(_)));
            } else {
                assert!(matches!(answer, HomeAnswer::Reply(reply) if reply["error"]["code"] == "not_found"));
            }
        }
    }

    /// Ask `method` on the phone channel with `lookup` as callosum's paired-devices
    /// answer, and return the Response body bytes the phone route writes for it. The
    /// route wraps every `PhoneAnswer::Reply` in `result`, a refusal body included
    /// (`{"result":{"error":…}}`), exactly as the daemon's phone dispatch does; only
    /// malformed params and the permissions ops become Error frames, and none of the
    /// pinned cases is one of those.
    async fn phone_bytes(
        store: &Arc<EncryptedStore>,
        fingerprint: &str,
        method: &str,
        lookup: Option<serde_json::Value>,
    ) -> Vec<u8> {
        let answer = secret_phone::serve_with_lookup(
            Arc::clone(store),
            fingerprint,
            Some("production"),
            method,
            &json!({}),
            tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE,
            async move { lookup },
        )
        .await;
        let secret_phone::PhoneAnswer::Reply(reply) = answer else {
            panic!("{method}: a pinned phone case must be a Response, not an Error frame");
        };
        serde_json::to_vec(&wrap_result(reply)).expect("reply bytes")
    }

    /// One vault, used for one case at a time so each case sets its own role.
    ///
    /// The store is the one the read surface serves, so a route bind and a routed
    /// request see the same vault, exactly as the daemon does.
    struct Rig {
        surface: Arc<ReadSurface>,
        admin: Arc<admin_surface::AdminSurface>,
        store: Arc<EncryptedStore>,
        routes: Arc<RouteEpochs>,
        db_path: std::path::PathBuf,
        _root: TestTempDir,
    }

    impl Rig {
        /// A vault with member mapping and phone mapping on, the phone bound on
        /// [`PHONE_CHANNEL`] and `reserved:aft` bound on [`PRINCIPAL_CHANNEL`]. It has no
        /// self id and no home setting, which is a single computer.
        async fn new(seed: u8) -> Self {
            // The store's own directory guard stays alive for the length of the test,
            // like every other rig here.
            let (surface, store, db_path, guard) = tmp_surface_with_store(seed);
            let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
            let vault_id =
                credentials_core::vault_id_for(db_path.parent().expect("db dir")).expect("vault id");
            let admin = Arc::new(admin_surface::AdminSurface::new(
                Arc::new(RefreshEngine::new(
                    Arc::clone(&store),
                    Vec::new(),
                    Arc::new(crate::test_support::NoHttp),
                )),
                credentials_core::admin_auth::AdminMacKey::derive(&key),
                vault_id,
                key.key_id(),
            ));
            store
                .set_federation_member_mapping_audited(
                    true,
                    AuditCtx::admin(AuditOp::FederationGateSet),
                )
                .expect("member mapping");
            store
                .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
                .expect("phone mapping");
            let routes = Arc::new(RouteEpochs::default());
            bind_reserved_route(
                &surface,
                &admin,
                &routes,
                PHONE_CHANNEL,
                1,
                "callosum",
                &format!("fed-phone:{PHONE_FP}"),
            )
            .await;
            bind_reserved_route(
                &surface,
                &admin,
                &routes,
                PRINCIPAL_CHANNEL,
                1,
                "aft",
                "",
            )
            .await;
            Rig {
                surface,
                admin,
                store,
                routes,
                db_path,
                _root: guard,
            }
        }

        async fn bind_direct(&self, app: Option<&str>) {
            self.bind_direct_at(app, 1).await;
        }

        async fn bind_direct_at(&self, app: Option<&str>, epoch: u32) {
            let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
                route_channel: DESKTOP_CHANNEL,
                epoch,
                target: subc_protocol::RouteTarget::ToolProvider {
                    module_id: credentials_core::contract::MODULE_ID.into(),
                },
                identity: subc_protocol::BindIdentity::new("desktop", "s"),
                principal: Some(subc_protocol::Principal::Direct),
                consumer_capabilities: None,
                role_versions: None,
                admission_facts: None,
                scope: None,
                call_mode: None,
            })
            .unwrap();
            let peer =
                RouteBindPeer::new().with_operator_app(app.map(|app| OperatorApp::new(app, 1)));
            bind.as_object_mut().unwrap().extend(
                serde_json::to_value(peer)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                0,
                0,
                1,
                serde_json::to_vec(&bind).unwrap(),
            )
            .unwrap();
            let (writer, mut replies) = mpsc::channel(1);
            handle_control_request(frame, &writer, &self.surface, &self.admin, &self.routes)
                .await
                .unwrap();
            assert_eq!(replies.try_recv().unwrap().header.ty, FrameType::Response);
        }

        async fn route(&self, channel: u16, method: &str, params: serde_json::Value) -> Frame {
            self.route_at(channel, 1, method, params).await
        }

        async fn route_at(&self, channel: u16, epoch: u32, method: &str, params: serde_json::Value) -> Frame {
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                channel,
                epoch,
                1,
                serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
            )
            .unwrap();
            let (control, _) = mpsc::channel(1);
            let (route, mut replies) = mpsc::channel(1);
            handle_frame(
                frame,
                &Egress { control, route },
                &self.surface,
                &self.admin,
                &self.routes,
            )
            .await
            .unwrap();
            let reply = replies.recv().await.expect("route reply");
            assert_eq!(
                (reply.header.channel, reply.header.epoch, reply.header.corr),
                (channel, epoch, 1)
            );
            reply
        }

        fn set_home(&self, home: Option<&str>) {
            self.store
                .set_secret_home_audited(home, AuditCtx::admin(AuditOp::SecretHomeSet))
                .expect("home setting");
        }

        fn set_self(&self, member: &str) {
            self.store
                .set_federation_self_member_audited(
                    member,
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .expect("self member");
        }

        fn set_desktop_confirm(&self, enabled: bool) {
            self.store.set_secret_desktop_confirm_audited(
                enabled,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            ).unwrap();
        }

        /// The row an older vault left when it was set to accept desktop approvals without a
        /// device key. No code writes it now, so it goes into the store file directly.
        fn store_old_unsigned_approval_setting(&self) {
            self.db().execute(
                "INSERT INTO settings (name, value, updated_at_ms)
                 VALUES ('secret.dev_desktop_approvals', 'true', 0)",
                [],
            ).unwrap();
        }

        /// `secret.home` on the phone's route, callosum answering the pairing.
        async fn ask_home(&self) -> Vec<u8> {
            self.phone(secret_phone::HOME_OP, Some(paired_devices()))
                .await
        }

        /// Leave `secrets.home_member` naming this vault's own self id, the state the
        /// operator command refuses to create (it stores `self` instead, so a home can
        /// never turn into a remote through a later self-id change). The store accepts
        /// only `self` here, so the setting goes into the store file directly, the way a
        /// vault damaged by hand carries it.
        fn store_home_naming_own_self_id(&self) {
            let conn = rusqlite::Connection::open(&self.db_path).expect("open the store file");
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0) \
                 ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                rusqlite::params!["secrets.home_member", SELF_MEMBER],
            )
            .expect("write the home setting");
        }

        /// `method` with empty params on the phone's route, the pairing lookup answered
        /// by `lookup` (`None` is no answer). Returns the exact reply body bytes.
        ///
        /// The daemon asks callosum for the pairing through its outbound client, and a
        /// test may not open one. So the answer is produced by
        /// `secret_phone::serve_with_lookup`, the function the route calls, handed
        /// `lookup` instead of a client. The route then runs the same request, and with
        /// no client attached it must be refused the transient `pairing_unavailable`
        /// before any role is read: if it starts answering phone requests some other way,
        /// the bytes pinned here would no longer be the ones the daemon serves, so this
        /// fails rather than silently drift.
        async fn phone(&self, method: &str, lookup: Option<serde_json::Value>) -> Vec<u8> {
            let caller = self.admin.route_caller(PHONE_CHANNEL);
            let federation::RouteCaller::Phone(fingerprint) = &caller else {
                panic!("channel {PHONE_CHANNEL} is the phone's route: {caller:?}");
            };
            let body = phone_bytes(&self.store, &fingerprint.fingerprint, method, lookup).await;
            let (kind, served) =
                sc_dispatch(&self.surface, &self.admin, caller, method, json!({})).await;
            if kind == FrameType::Response {
                let served: serde_json::Value =
                    serde_json::from_slice(&served).expect("route reply JSON");
                assert_eq!(
                    served,
                    wrap_result(serde_json::json!({"error":{
                        "code":"pairing_unavailable","class":"transient",
                    }})),
                    "{method}: with no outbound client the route never hears from callosum"
                );
            }
            body
        }

        /// `method` with empty params on the ordinary principal's route.
        async fn principal(&self, method: &str) -> Vec<u8> {
            let caller = self.admin.route_caller(PRINCIPAL_CHANNEL);
            assert!(
                matches!(caller, federation::RouteCaller::Principal(_)),
                "channel {PRINCIPAL_CHANNEL} is a plain principal's route: {caller:?}"
            );
            let (kind, body) = sc_dispatch(&self.surface, &self.admin, caller, method, json!({})).await;
            assert_operator_carrier_required(kind, &body, method);
            body
        }
    }

    mod desktop_confirm_tests {
        use super::*;
        include!("desktop_confirm_tests.rs");
    }

    fn hex_of(bytes: &[u8]) -> String {
        use sha2::Digest as _;
        sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// One pinned case: the request, and the reply as the exact bytes the phone decodes
    /// plus their SHA-256, so the app can check the bytes it ships are these.
    fn case(name: &str, method: &str, reply: &[u8]) -> serde_json::Value {
        let value: serde_json::Value = serde_json::from_slice(reply)
            .unwrap_or_else(|e| panic!("{name}: reply is not JSON ({e}): {reply:?}"));
        json!({
            "case": name,
            "request": {"method": method, "params": {}},
            "reply_b64url": URL_SAFE_NO_PAD.encode(reply),
            "reply_sha256": hex_of(reply),
            "reply": value,
        })
    }

    /// Every case, ready to be pinned. The phone replies come from the route's own
    /// handler with a fixed pairing answer, the plain-principal refusal from the real
    /// dispatch, and `Rig::phone` runs each phone request through the dispatch as well.
    async fn emitted() -> serde_json::Value {
        // A vault that never joined a federation, with no home setting: it is a single
        // computer and serves its own secrets.
        let single = Rig::new(221).await;
        assert_eq!(single.store.secret_home_role(), SecretHomeRole::Single);
        let unset = single.ask_home().await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&unset).unwrap(),
            json!({"result":{"home":true,"home_member_id":null}})
        );

        // The home: the setting is `self`, and the reply names the self id.
        let home = Rig::new(222).await;
        home.set_self(SELF_MEMBER);
        home.set_home(Some("self"));
        home.set_desktop_confirm(true);
        let at_home = home.ask_home().await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&at_home).unwrap(),
            json!({"result":{"home":true,"home_member_id":SELF_MEMBER}})
        );

        // Remote: another computer is the home. The phone learns where to go, and every
        // phone op on this vault is refused with the home named before anything else.
        let remote = Rig::new(223).await;
        remote.set_self(SELF_MEMBER);
        remote.set_home(Some(HOME_MEMBER));
        let at_remote = remote.ask_home().await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&at_remote).unwrap(),
            json!({"result":{"home":false,"home_member_id":HOME_MEMBER}})
        );
        let audit_rows = remote.store.read_audit(None).unwrap().len();
        let refused_list = remote.phone("secret.list", Some(paired_devices())).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&refused_list).unwrap(),
            json!({"result":{"error":{
                "code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME_MEMBER,
            }}})
        );
        assert_eq!(
            remote.store.read_audit(None).unwrap().len(),
            audit_rows,
            "a refused phone op writes nothing"
        );

        // A setting naming a member while the self id equals it: this vault cannot tell
        // whether it is the home, so `secret.home` gets the setup refusal.
        //
        // `set_secret_home_audited` stores a member that equals the live self id as
        // `self`, so this pair of settings is written the way a vault damaged by hand
        // carries it.
        let unplaceable = Rig::new(224).await;
        unplaceable.set_self(SELF_MEMBER);
        unplaceable.store_home_naming_own_self_id();
        let incomplete = unplaceable.ask_home().await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&incomplete).unwrap(),
            json!({"result":{"error":{
                "code":"remote_setup_incomplete","class":"permanent","remedy_member":SELF_MEMBER,
            }}})
        );

        // An ordinary principal gets a route error, never a home role.
        let plain = single.principal(secret_phone::HOME_OP).await;
        let mut plain = case("home.refused.not_phone_route", secret_phone::HOME_OP, &plain);
        plain["reply_frame_type"] = json!("error");

        json!({
            "v": "ck-secret-home-vectors/v2",
            "member_ids": {
                "self": SELF_MEMBER,
                "home": HOME_MEMBER,
            },
            "phone_fingerprint": PHONE_FP,
            "pairing_id": "pair-home",
            "cases": [
                case("home.unset.single", secret_phone::HOME_OP, &unset),
                case("home.self.named", secret_phone::HOME_OP, &at_home),
                case("home.remote.named", secret_phone::HOME_OP, &at_remote),
                case("list.refused.remote", "secret.list", &refused_list),
                case("home.refused.unplaceable", secret_phone::HOME_OP, &incomplete),
                plain,
            ],
        })
    }

    /// The pinned file, rewritten when `CK_EMIT_SECRET_VECTORS` is set and compared
    /// byte for byte against freshly generated replies otherwise.
    #[tokio::test]
    async fn secret_home_ckios_vectors_are_emitted_by_vault_code_and_pinned() {
        let emitted = emitted().await;
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors");
        let v1: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("secret-home-v1.json")).unwrap()).unwrap();
        let phone_cases = |value: &serde_json::Value| serde_json::to_vec(
            &value["cases"].as_array().unwrap().iter()
                .filter(|case| case["case"] != "home.refused.not_phone_route")
                .collect::<Vec<_>>(),
        ).unwrap();
        assert_eq!(phone_cases(&emitted), phone_cases(&v1));
        let pinned = dir.join("secret-home-v2.json");
        let bytes = serde_json::to_vec_pretty(&emitted).unwrap();
        let sums_path = dir.join("SHA256SUMS");
        let sums = std::fs::read_to_string(&sums_path).unwrap();
        let line = format!("{}  secret-home-v2.json", hex_of(&bytes));
        if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
            std::fs::write(&pinned, &bytes).unwrap();
            let mut updated = String::new();
            for entry in sums.lines().filter(|entry| !entry.ends_with("  secret-home-v2.json")) {
                updated.push_str(entry);
                updated.push('\n');
            }
            updated.push_str(&line);
            updated.push('\n');
            std::fs::write(&sums_path, updated).unwrap();
            println!("emitted the CKIOS secret-home vectors");
        } else {
            assert_eq!(std::fs::read(&pinned).expect("pinned CKIOS home vectors"), bytes);
            assert_eq!(sums.lines().filter(|entry| entry.ends_with("  secret-home-v2.json")).collect::<Vec<_>>(), [line]);
        }
    }

    /// Serializes vector emission: the desktop generator tests pin files in one
    /// folder from parallel threads, and each one rewrites that folder's
    /// SHA256SUMS after its own file, so a sums rewrite must not interleave
    /// with another test's file write. A poisoned lock means another emitter
    /// already failed; take it anyway so each test still reports its own verdict.
    static EMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A folder's SHA256SUMS text: `<hex>  <name>` lines over its JSON files
    /// sorted by name, the same format as
    /// `vault-access-approval-vectors-v1/SHA256SUMS`. The sums file itself and
    /// the README are not hashed.
    fn desktop_folder_sums(dir: &std::path::Path) -> String {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".json"))
            .collect();
        names.sort();
        names
            .iter()
            .map(|name| format!("{}  {name}\n", hex_of(&std::fs::read(dir.join(name)).unwrap())))
            .collect()
    }

    /// Check or rewrite `dir`'s SHA256SUMS, mirroring
    /// `vault_access_approval_samples_regenerate_byte_for_byte`: emit mode
    /// rewrites it, check mode fails when it differs.
    fn pin_desktop_sums(dir: &std::path::Path, emit: bool) {
        if emit {
            std::fs::write(dir.join("SHA256SUMS"), desktop_folder_sums(dir)).unwrap();
        } else {
            assert_eq!(
                std::fs::read(dir.join("SHA256SUMS")).unwrap_or_default(),
                desktop_folder_sums(dir).as_bytes(),
                "SHA256SUMS differs; regenerate with CK_EMIT_SECRET_VECTORS=1",
            );
        }
    }

    fn pin_desktop_case(name: &str, params: serde_json::Value, reply: &Frame) {
        pin_desktop_sample("secret-home-desktop-v1", name, secret_phone::HOME_OP, params, reply);
    }

    fn pin_desktop_sample(
        folder: &str, name: &str, method: &str, params: serde_json::Value, reply: &Frame,
    ) {
        let mut sample = case(name, method, &reply.body);
        sample["request"]["params"] = params;
        sample["reply_frame_type"] = json!(match reply.header.ty {
            FrameType::Response => "response",
            FrameType::Error => "error",
            other => panic!("{name}: unexpected reply frame type {other:?}"),
        });
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
            .join("tests/vectors")
            .join(folder);
        let pinned = dir.join(format!("{name}.json"));
        let emit = std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some();
        let with_sums = matches!(folder, "desktop-secrets-v1" | "secret-home-desktop-v1" | "secret-key-unusable-v1");
        if folder == "desktop-secrets-v1" && name == "list.result" {
            crate::test_support::project_legacy_secret_list(&mut sample["reply"]["result"]);
            let bytes = serde_json::to_vec(&sample["reply"]).unwrap();
            sample["reply_b64url"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
            sample["reply_sha256"] = json!(hex_of(&bytes));
        }
        if (folder == "desktop-secrets-v1" && name.starts_with("put.") || folder == "secret-key-unusable-v1")
            && name.ends_with(".stored") {
            // Each put mints a fresh incarnation. Keep the recorded one so the
            // pinned bytes (and their sums) are stable across regenerations;
            // a changed reply shape still lands on disk. A first-ever record
            // keeps its fresh incarnation.
            if let Ok(recorded) = std::fs::read(&pinned) {
                let recorded: serde_json::Value = serde_json::from_slice(&recorded).unwrap();
                let body = &mut sample["reply"];
                assert_eq!(serde_json::to_vec(body).unwrap(), reply.body);
                let token = body["result"]["incarnation"].as_str().unwrap();
                assert_eq!(token.len(), 32);
                assert!(token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
                body["result"]["incarnation"] =
                    recorded["reply"]["result"]["incarnation"].clone();
                let bytes = serde_json::to_vec(body).unwrap();
                sample["reply_b64url"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
                sample["reply_sha256"] = json!(hex_of(&bytes));
            }
        }
        if emit {
            let _guard = EMIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&pinned, serde_json::to_vec_pretty(&sample).unwrap()).unwrap();
            if with_sums {
                pin_desktop_sums(&dir, true);
            }
        } else {
            let expected = std::fs::read(&pinned)
                .unwrap_or_else(|error| panic!("read {}: {error}", pinned.display()));
            assert_eq!(serde_json::to_vec_pretty(&sample).unwrap(), expected, "desktop vector changed: {name}");
            if with_sums {
                pin_desktop_sums(&dir, false);
            }
        }
    }

    #[tokio::test]
    async fn secret_home_desktop_role_samples_match_the_phone() {
        let rig = Rig::new(225).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        for (name, setting, mut expected) in [
            ("home.unset.single", None, json!({"home":true,"home_member_id":null})),
            ("home.self.named", Some("self"), json!({"home":true,"home_member_id":SELF_MEMBER})),
            ("home.remote.named", Some(HOME_MEMBER), json!({"home":false,"home_member_id":HOME_MEMBER})),
            ("home.refused.unplaceable", Some(SELF_MEMBER), json!({"error":{
                "code":"remote_setup_incomplete","class":"permanent","remedy_member":SELF_MEMBER,
            }})),
        ] {
            match setting {
                None => {}
                Some(SELF_MEMBER) => rig.store_home_naming_own_self_id(),
                Some(setting) => {
                    rig.set_self(SELF_MEMBER);
                    rig.set_home(Some(setting));
                }
            }
            let params = json!({});
            let reply = rig.route(DESKTOP_CHANNEL, secret_phone::HOME_OP, params.clone()).await;
            assert_eq!(reply.header.ty, FrameType::Response, "{name}");
            assert_eq!(rig.ask_home().await, serde_json::to_vec(&json!({"result": expected})).unwrap(), "{name}: phone reply bytes");
            if expected.get("home").is_some() {
                expected["desktop_approval"] = json!({"mode":"off","device_fingerprint":null});
            }
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap(), json!({"result": expected}), "{name}");
            pin_desktop_case(name, params, &reply);
        }
    }

    async fn desktop_home_approval_case(
        confirm: bool,
        member: Option<&str>,
        approval: serde_json::Value,
    ) -> Frame {
        let rig = Rig::new(225).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        if let Some(member) = member {
            rig.set_self(member);
        }
        rig.set_desktop_confirm(confirm);
        rig.store_old_unsigned_approval_setting();
        let reply = rig.route(DESKTOP_CHANNEL, secret_phone::HOME_OP, json!({})).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap(), json!({
            "result":{"home":true,"home_member_id":null,"desktop_approval":approval},
        }));
        reply
    }

    #[tokio::test]
    async fn secret_home_desktop_approval_confirm_names_this_computer() {
        let reply = desktop_home_approval_case(true, Some(SELF_MEMBER), json!({
            "mode":"confirm","device_fingerprint":"00000000000000000000000000000011",
        })).await;
        pin_desktop_case("home.confirm", json!({}), &reply);
    }

    /// Two published samples show a desktop that approved without a device key:
    /// `mode: development` from `secret.home`, and a delete committed that way. No vault
    /// answers so any more, so nothing can replay or regenerate them; they only have to
    /// keep their published bytes.
    #[test]
    fn published_unsigned_desktop_samples_keep_their_bytes() {
        let vectors = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors");
        for (name, digest) in [
            (
                "secret-home-desktop-v1/home.development.json",
                "9794141d251f32a184a7f7d8464a25db0da12de59aeec54ed8f31a4f7e2c5338",
            ),
            (
                "desktop-secrets-v1/delete.commit.development.json",
                "ed04a7a37bb53651c22f6bf322fe30ee64a4bc5fae8df0ef4ec434b4d67e7722",
            ),
        ] {
            assert_eq!(hex_of(&std::fs::read(vectors.join(name)).unwrap()), digest, "{name}");
        }
    }

    #[tokio::test]
    async fn secret_home_desktop_approval_off_without_confirmation() {
        let reply = desktop_home_approval_case(false, Some(SELF_MEMBER), json!({
            "mode":"off","device_fingerprint":null,
        })).await;
        pin_desktop_case("home.off", json!({}), &reply);
    }

    #[tokio::test]
    async fn secret_home_desktop_approval_off_without_self_member() {
        desktop_home_approval_case(true, None, json!({
            "mode":"off","device_fingerprint":null,
        })).await;
    }

    #[tokio::test]
    async fn secret_home_desktop_approval_off_with_reserved_self_member() {
        desktop_home_approval_case(true, Some("fed-computer:00000000000000000000000000000000"), json!({
            "mode":"off","device_fingerprint":null,
        })).await;
    }

    #[tokio::test]
    async fn secret_home_desktop_unstamped_direct_route_is_refused() {
        let rig = Rig::new(226).await;
        rig.bind_direct(None).await;
        let params = json!({});
        let reply = rig.route(DESKTOP_CHANNEL, secret_phone::HOME_OP, params.clone()).await;
        assert_operator_carrier_required(reply.header.ty, &reply.body, secret_phone::HOME_OP);
        let malformed = rig.route(DESKTOP_CHANNEL, secret_phone::HOME_OP, json!(false)).await;
        assert_eq!(malformed.header.ty, reply.header.ty);
        assert_eq!(malformed.body, reply.body);
        pin_desktop_case("home.refused.unstamped", params, &reply);
    }

    #[tokio::test]
    async fn secret_home_desktop_rejects_nonempty_or_non_object_params_like_phone() {
        let rig = Rig::new(227).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        for params in [json!({"extra":true}), json!({"enrollment_token":null}), json!([]), json!(null)] {
            let reply = rig.route(DESKTOP_CHANNEL, secret_phone::HOME_OP, params.clone()).await;
            assert_eq!(reply.header.ty, FrameType::Error, "{params}");
            let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(body["code"], "invalid_params", "{params}");
            let phone = rig.route(PHONE_CHANNEL, secret_phone::HOME_OP, params.clone()).await;
            assert_eq!(reply.header.ty, phone.header.ty, "{params}");
            assert_eq!(reply.body, phone.body, "{params}");
            if params.get("extra").is_some() {
                pin_desktop_case("home.refused.invalid_params", params, &reply);
            }
        }
    }

    #[tokio::test]
    async fn secret_home_desktop_does_not_open_other_phone_ops() {
        let rig = Rig::new(228).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        rig.store_old_unsigned_approval_setting();
        let refused = serde_json::to_vec(&uniform_not_found()).unwrap();
        for method in secret_phone::PHONE_OPS {
            // These operations have their own desktop dispatch.
            if matches!(method, secret_phone::LIST_OP | crate::secret_copies::CHECK_OP | crate::secret_copies::COPIES_OP | secret_phone::DELETE_OP | secret_phone::OP_PASSKEY_SEAL_PHONE | connect_describe::OP | crate::key_take_back::OP) {
                continue;
            }
            let reply = rig.route(DESKTOP_CHANNEL, method, json!({})).await;
            assert_eq!(reply.header.ty, FrameType::Response, "{method}");
            assert_eq!(reply.body, refused, "{method}");
        }
        let signed = json!({"envelope_b64url":"AA","signature_b64url":"AA"});
        let reply = rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, signed).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(reply.body, refused);
    }

    const DESKTOP_SECRET_NAME: &str = "desktop-key";
    const DESKTOP_GRANT: &str = "01HF7YAT000000000000000001";
    const DESKTOP_DELETE_ID: &str = "01HF7YAT000000000000000002";
    const DESKTOP_INCARNATION: &str = "0123456789abcdef0123456789abcdef";
    const DESKTOP_SAMPLE_TIME_MS: i64 = 1_700_000_000_000;

    fn put_params() -> serde_json::Value {
        key_put_params(DESKTOP_SECRET_NAME, "authorization_bearer", b"fixture-only")
    }

    fn key_put_params(name: &str, location: &str, key: &[u8]) -> serde_json::Value {
        use credentials_core::{agent_secret::{deposit_plaintext, SecretMaterial}, secret::Secret};
        let material = deposit_plaintext(&SecretMaterial::ApiKey(Secret::new(key.to_vec())));
        json!({"op":"admin.secret_put","v":2,"name":name,"kind":"agent_api_key",
            "host":"x.test","location":location,"material_b64url":URL_SAFE_NO_PAD.encode(material.expose())})
    }

    /// Let the trusted desktop approve, with a person who answers "Verify it's you".
    fn confirm_on_desktop(rig: &Rig) -> Arc<crate::operator_confirmation::StandIn> {
        rig.set_desktop_confirm(true);
        crate::operator_confirmation::StandIn::attach(
            &rig.admin, Ok(crate::operator_confirmation::confirmed()), None,
        )
    }

    /// A delete as the trusted desktop sends it, naming this computer.
    fn confirmed_commit(mut envelope: serde_json::Value) -> serde_json::Value {
        envelope["device_fingerprint"] = json!(SELF_MEMBER.strip_prefix("fed-computer:").unwrap());
        unsigned_commit(&envelope)
    }

    fn pin_secrets_case(name: &str, method: &str, params: serde_json::Value, reply: &Frame) {
        pin_desktop_sample("desktop-secrets-v1", name, method, params, reply);
    }

    fn result(reply: &Frame) -> serde_json::Value {
        assert_eq!(reply.header.ty, FrameType::Response);
        serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["result"].clone()
    }

    fn assert_uniform_refusal(reply: &Frame) {
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(reply.body, serde_json::to_vec(&uniform_not_found()).unwrap());
    }

    const KEY_SAMPLES: &str = "secret-key-unusable-v1";
    const KEY_SAMPLE_NAME: &str = "service-sample";
    const SHORT_KEY: &[u8] = b"abcdefghijklmno";
    const GOOD_KEY: &[u8] = b"abcdefghijklmnop";
    const NON_ASCII_KEY: &[u8] = "sample-key-accent-é".as_bytes();

    fn key_refusal_cases() -> [(&'static str, &'static [u8], serde_json::Value); 3] {
        [
            ("too_short", SHORT_KEY, json!({"min_length":16}), "secret_key_too_short"),
            ("placeholder_text", b"test-{{ck-secret:foreign}}", json!({}), "secret_key_placeholder"),
            ("unsendable_character", NON_ASCII_KEY, json!({}), "secret_key_unsendable"),
        ].map(|(reason, key, mut error, cause)| {
            error["code"] = json!("secret_key_unusable");
            error["class"] = json!("permanent");
            error["reason"] = json!(reason);
            error["detail"] = json!({"causes":[{"code":cause,"group":"input","started":"no"}]});
            (reason, key, json!({"error":error}))
        })
    }

    fn key_store_counts(rig: &Rig) -> (i64, i64, i64) {
        rig.db().query_row(
            "SELECT (SELECT count(*) FROM agent_secrets),
                    (SELECT count(*) FROM secret_deposit_tombstones),
                    (SELECT count(*) FROM audit_log)",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap()
    }

    #[tokio::test]
    async fn secret_key_unusable_desktop_samples_are_pinned_to_operator_op() {
        let rig = Rig::new(239).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        let before = key_store_counts(&rig);
        for (reason, key, expected) in key_refusal_cases() {
            let params = key_put_params(KEY_SAMPLE_NAME, "authorization_bearer", key);
            let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, params.clone()).await;
            assert_eq!(result(&reply), expected);
            assert_eq!(key_store_counts(&rig), before);
            pin_desktop_sample(KEY_SAMPLES, &format!("operator.{reason}"), OP_OPERATOR_OP, params, &reply);
        }
        let params = key_put_params(KEY_SAMPLE_NAME, "authorization_bearer", GOOD_KEY);
        let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, params.clone()).await;
        assert_eq!(result(&reply)["status"], "stored");
        pin_desktop_sample(KEY_SAMPLES, "operator.stored", OP_OPERATOR_OP, params, &reply);
        let params = key_put_params(KEY_SAMPLE_NAME, "authorization_bearer", SHORT_KEY);
        let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, params).await;
        assert_eq!(result(&reply), key_refusal_cases()[0].2);

        let params = key_put_params("query-sample", "query:token", NON_ASCII_KEY);
        let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, params).await;
        assert_eq!(result(&reply)["status"], "stored");
    }

    fn sample_phone_deposit(
        sender: &str, vault_pub: &[u8], serial: u8, id: &str, name: &str,
        location: &str, key: &[u8],
    ) -> serde_json::Value {
        use credentials_core::{agent_secret as secrets, kem, secret::Secret};
        let scope = secrets::SecretScope::ApiKey {
            host: "x.test".into(), path_prefix: None, location: location.into(),
        };
        let aad = secrets::deposit_aad(id, SELF_MEMBER, name, &scope).unwrap();
        let plaintext = secrets::deposit_plaintext(&secrets::SecretMaterial::ApiKey(Secret::new(key.to_vec())));
        let (enc, ciphertext) = kem::seal_auth_with_ephemeral_ikm(
            sender, vault_pub, plaintext.expose(), secrets::DEPOSIT_INFO, &aad, [serial; 32],
        ).unwrap();
        json!({"deposit_id":id,"member_id":SELF_MEMBER,"name":name,"kind":"agent_api_key",
            "host":"x.test","location":location,"enc_b64url":URL_SAFE_NO_PAD.encode(enc),
            "ciphertext_b64url":URL_SAFE_NO_PAD.encode(ciphertext)})
    }

    #[tokio::test]
    async fn secret_key_unusable_phone_samples_are_pinned_to_secret_deposit() {
        use credentials_core::{agent_secret::DEPOSIT_KEY_ID, kem};
        let rig = Rig::new(240).await;
        rig.set_self(SELF_MEMBER);
        let vault_pem = kem::pem_from_scalar(&[18; 32]);
        let (vault_pub, _) = kem::public_half(&vault_pem).unwrap();
        rig.store.create(DEPOSIT_KEY_ID, &VaultRecord::new_static(
            CredentialKind::KemKey, "fixture", vault_pem.into_bytes(), None,
        )).unwrap();
        let sender = kem::pem_from_scalar(&[19; 32]);
        let (sender_pub, _) = kem::public_half(&sender).unwrap();
        let signer = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
        let register = json!({"deposit_pub":sc_hex(&sender_pub),
            "approval_pub":sc_hex(signer.verifying_key().to_encoded_point(false).as_bytes())});
        let answer = rig.phone_with_params("secret.phone_keys_register", &register).await;
        assert!(matches!(answer, secret_phone::PhoneAnswer::Reply(reply) if reply == json!({"status":"stored"})));

        let method = "secret.deposit";
        let id = "01ARZ3NDEKTSV4RRFFQ69G5FA1";
        let before = key_store_counts(&rig);
        for (index, (reason, key, expected)) in key_refusal_cases().into_iter().enumerate() {
            let params = sample_phone_deposit(&sender, &vault_pub, 40 + index as u8, id,
                KEY_SAMPLE_NAME, "header:X-Api-Key", key);
            let reply = rig.phone_frame(method, &params).await;
            assert_eq!(result(&reply), expected);
            assert_eq!(key_store_counts(&rig), before);
            pin_desktop_sample(KEY_SAMPLES, &format!("deposit.{reason}"), method, params, &reply);
        }
        let params = sample_phone_deposit(&sender, &vault_pub, 43, id,
            KEY_SAMPLE_NAME, "header:X-Api-Key", GOOD_KEY);
        let reply = rig.phone_frame(method, &params).await;
        assert_eq!(result(&reply)["status"], "stored");
        pin_desktop_sample(KEY_SAMPLES, "deposit.stored", method, params, &reply);

        let params = sample_phone_deposit(&sender, &vault_pub, 44, "01ARZ3NDEKTSV4RRFFQ69G5FA2",
            KEY_SAMPLE_NAME, "header:X-Api-Key", SHORT_KEY);
        assert_eq!(result(&rig.phone_frame(method, &params).await), key_refusal_cases()[0].2);
        let params = sample_phone_deposit(&sender, &vault_pub, 45, "01ARZ3NDEKTSV4RRFFQ69G5FA3",
            "query-sample", "query:token", NON_ASCII_KEY);
        assert_eq!(result(&rig.phone_frame(method, &params).await)["status"], "stored");
    }

    impl Rig {
        fn db(&self) -> rusqlite::Connection {
            rusqlite::Connection::open(&self.db_path).unwrap()
        }

        async fn put_desktop_key(&self) -> Frame {
            // The published request predates the key-length rule. Keep pinning its
            // request and reply, substituting only the material for live dispatch.
            let mut params = put_params();
            params["material_b64url"] = key_put_params(DESKTOP_SECRET_NAME,
                "authorization_bearer", b"fixture-only-key")["material_b64url"].clone();
            let reply = self.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, params).await;
            assert_eq!(result(&reply)["status"], "stored");
            reply
        }

        fn add_desktop_grant(&self) {
            assert_eq!(self.db().execute(
                "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,agent_id,covered)
                 SELECT ?1,name,incarnation,'reserved:aft','head','desktop-head','scope','permanent',0,?2,?3,'desktop-agent',
                        (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=agent_secrets.incarnation)
                 FROM agent_secrets WHERE name=?4",
                rusqlite::params![DESKTOP_GRANT, DESKTOP_SAMPLE_TIME_MS, "00".repeat(32), DESKTOP_SECRET_NAME],
            ).unwrap(), 1);
        }

        fn pin_secret_incarnation(&self, name: &str, incarnation: &str) {
            let mut conn = self.db();
            let tx = conn.transaction().unwrap();
            credentials_core::test_support::secret_fixtures::pin_incarnation(&tx, name, incarnation, None).unwrap();
            tx.commit().unwrap();
        }

        async fn phone_with_params(&self, method: &str, params: &serde_json::Value) -> secret_phone::PhoneAnswer {
            secret_phone::serve_with_lookup(Arc::clone(&self.store), PHONE_FP, Some("production"), method, params,
                tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE, async { Some(paired_devices()) },
            ).await
        }

        async fn phone_frame(&self, method: &str, params: &serde_json::Value) -> Frame {
            let request = Frame::build_with_version(PROTOCOL_VERSION, FrameType::Request,
                Flags::new(false, Priority::Interactive, false), PHONE_CHANNEL, 1, 1, vec![]).unwrap();
            let (writer, mut replies) = mpsc::channel(1);
            send_phone_answer(&writer, request.header, self.phone_with_params(method, params).await).await.unwrap();
            replies.try_recv().unwrap()
        }

        async fn register_sample_phone(&self) {
            let signer = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
            let point = signer.verifying_key().to_encoded_point(false);
            let approval_pub: String = point.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
            let params = json!({"deposit_pub":"10".repeat(32), "approval_pub":approval_pub});
            let answer = self.phone_with_params("secret.phone_keys_register", &params).await;
            assert!(matches!(answer, secret_phone::PhoneAnswer::Reply(reply) if reply == json!({"status":"stored"})));
        }

        async fn assert_phone_parity(&self, method: &str, params: &serde_json::Value, desktop: &Frame) {
            let answer = self.phone_with_params(method, params).await;
            let (writer, mut replies) = mpsc::channel(1);
            send_phone_answer(&writer, desktop.header, answer).await.unwrap();
            let phone = replies.try_recv().unwrap();
            assert_eq!(desktop.header.ty, phone.header.ty, "{method}");
            assert_eq!(desktop.body, phone.body, "{method}");
        }
    }

    #[tokio::test]
    async fn desktop_secrets_list_matches_phone_and_emits_samples() {
        let rig = Rig::new(229).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        let put = rig.put_desktop_key().await;
        pin_secrets_case("put.stored", OP_OPERATOR_OP, put_params(), &put);
        rig.pin_secret_incarnation(DESKTOP_SECRET_NAME, DESKTOP_INCARNATION);
        rig.add_desktop_grant();
        use credentials_core::{agent_secret::{deposit_plaintext, SecretMaterial}, secret::Secret};
        let login_material = deposit_plaintext(&SecretMaterial::SiteLogin {
            username: Secret::new("fixture-user".to_owned()),
            password: Secret::new("fixture-only".to_owned()),
            otpauth: None,
        });
        let login = json!({"op":"admin.secret_put","v":2,"name":"desktop-login","kind":"site_login",
            "origin":"https://x.test","material_b64url":URL_SAFE_NO_PAD.encode(login_material.expose())});
        let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, login).await;
        assert_eq!(result(&reply)["status"], "stored");
        rig.pin_secret_incarnation("desktop-login", "fedcba9876543210fedcba9876543210");

        let method = secret_phone::LIST_OP;
        let params = json!({});
        // The desktop must work with neither a phone registration nor a pairing answer.
        let reply = rig.route(DESKTOP_CHANNEL, method, params.clone()).await;
        let listed = result(&reply);
        assert_eq!(listed["secrets"][0]["grants"][0]["agent_id"], "desktop-agent");
        assert_eq!(listed["secrets"][1]["kind"], "site_login");
        let observations: i64 = rig.db().query_row("SELECT count(*) FROM secret_phone_observations", [], |r| r.get(0)).unwrap();
        assert_eq!(observations, 0);
        rig.register_sample_phone().await;
        rig.assert_phone_parity(method, &params, &reply).await;
        pin_secrets_case("list.result", method, params.clone(), &reply);

        let revoke = json!({"op":"admin.secret_revoke_grant","v":2,"grant_id":DESKTOP_GRANT});
        let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, revoke.clone()).await;
        assert_eq!(result(&reply), json!({"outcome":"revoked"}));
        pin_secrets_case("revoke.result", OP_OPERATOR_OP, revoke, &reply);
        let reply = rig.route(DESKTOP_CHANNEL, method, params.clone()).await;
        assert_eq!(result(&reply)["secrets"][0]["grants"], json!([]));

        let remote = Rig::new(230).await;
        remote.bind_direct(Some(DESKTOP_APP)).await;
        remote.set_self(SELF_MEMBER);
        remote.set_home(Some(HOME_MEMBER));
        let reply = remote.route(DESKTOP_CHANNEL, method, params.clone()).await;
        assert_eq!(result(&reply), json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME_MEMBER}}));
        remote.assert_phone_parity(method, &params, &reply).await;
        pin_secrets_case("list.refused.not-home", method, params, &reply);
    }

    fn site_login_put_params(name: &str, otpauth: Option<&str>) -> serde_json::Value {
        use credentials_core::{
            agent_secret::{deposit_plaintext, SecretMaterial},
            secret::Secret,
        };
        let material = deposit_plaintext(&SecretMaterial::SiteLogin {
            username: Secret::new("desktop-user".to_owned()),
            password: Secret::new("fixture-only-password".to_owned()),
            otpauth: otpauth.map(|uri| Secret::new(uri.to_owned())),
        });
        json!({
            "op": "admin.secret_put", "v": 2, "name": name, "kind": "site_login",
            "origin": "https://login.example.test",
            "material_b64url": URL_SAFE_NO_PAD.encode(material.expose()),
        })
    }

    fn sudo_put_params(user: &str) -> serde_json::Value {
        use credentials_core::{
            agent_secret::{deposit_plaintext, SecretMaterial},
            secret::Secret,
        };
        let material = deposit_plaintext(&SecretMaterial::LocalProgram(Secret::new(
            "fixture-only-password".to_owned(),
        )));
        json!({
            "op": "admin.secret_put", "v": 2, "name": "desktop-sudo", "kind": "local_program",
            "program": "sudo", "use": "sudo_password", "targets": [{"user": user}],
            "material_b64url": URL_SAFE_NO_PAD.encode(material.expose()),
        })
    }

    #[tokio::test]
    async fn desktop_secrets_put_site_login_emits_samples() {
        let rig = Rig::new(236).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;

        for (case, name, otpauth) in [
            ("put.site-login.stored", "desktop-site-login", None),
            (
                "put.site-login.with-otp.stored",
                "desktop-site-login-with-otp",
                Some("otpauth://totp/Example:desktop-user?secret=JBSWY3DPEHPK3PXP&issuer=Example"),
            ),
        ] {
            let params = site_login_put_params(name, otpauth);
            let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, params.clone()).await;
            let stored = result(&reply);
            assert_eq!(stored["status"], "stored", "{case}: {stored}");
            pin_secrets_case(case, OP_OPERATOR_OP, params, &reply);
        }
    }

    #[tokio::test]
    async fn desktop_secrets_put_sudo_emits_samples() {
        let rig = Rig::new(237).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        let method = OP_OPERATOR_OP;
        let valid = sudo_put_params("root");

        let reply = rig.route(DESKTOP_CHANNEL, method, valid.clone()).await;
        assert_eq!(
            result(&reply)["error"]["code"],
            "secret_local_programs_disabled",
        );
        pin_secrets_case("put.sudo.refused.setting-off", method, valid.clone(), &reply);

        rig.store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let invalid = sudo_put_params("");
        let reply = rig.route(DESKTOP_CHANNEL, method, invalid.clone()).await;
        assert_eq!(result(&reply)["error"]["code"], "invalid_credential_id");
        pin_secrets_case("put.sudo.refused.invalid-target", method, invalid, &reply);

        let reply = rig.route(DESKTOP_CHANNEL, method, valid.clone()).await;
        let stored = result(&reply);
        assert_eq!(stored["status"], "stored", "{stored}");
        pin_secrets_case("put.sudo.stored", method, valid, &reply);
    }

    #[tokio::test]
    async fn desktop_program_secret_put_validates_and_stores_only_when_enabled() {
        let rig = Rig::new(240).await;
        rig.bind_direct(Some(DESKTOP_APP)).await;
        let program: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-core/tests/fixtures/program_secret_put/v4.json"
        )).unwrap();
        let marked: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-core/tests/fixtures/program_secret_put/v4-this-computer-only.json"
        )).unwrap();
        let tip = rig.store.audit_tip().unwrap();
        let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, program.clone()).await;
        assert_eq!(result(&reply)["error"]["code"], "secret_local_programs_disabled");

        let mut legacy_mark = program.clone();
        legacy_mark["v"] = 2.into();
        let mut null_location = program.clone();
        null_location["location"] = serde_json::Value::Null;
        for invalid in [legacy_mark, null_location] {
            let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, invalid).await;
            assert_eq!(result(&reply)["error"]["code"], "invalid_params");
        }
        let mut missing_website = program.clone();
        missing_website["v"] = 2.into();
        missing_website.as_object_mut().unwrap().remove("programs_only");
        let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, missing_website).await;
        assert_eq!(result(&reply)["error"]["code"], "invalid_credential_id");
        assert_eq!(rig.store.audit_tip().unwrap(), tip);
        let db = rig.db();
        let count: u32 = db.query_row("SELECT count(*) FROM agent_secrets", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);

        rig.store.set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet)).unwrap();
        for params in [program, marked] {
            let name = params["name"].as_str().unwrap().to_owned();
            let reply = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, params).await;
            let stored = result(&reply);
            assert_eq!(stored["status"], "stored", "{stored}");
            let row: (String, Option<String>, String) = db.query_row(
                "SELECT scope_json, location, incarnation FROM agent_secrets WHERE name=?1",
                [&name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).unwrap();
            assert_eq!(row.0, r#"{"rules":[]}"#);
            assert_eq!(row.1, None);
            assert_eq!(stored["incarnation"], row.2);
        }
    }

    fn delete_envelope(request: &serde_json::Value) -> serde_json::Value {
        let statement = URL_SAFE_NO_PAD.decode(request["statement_b64url"].as_str().unwrap()).unwrap();
        json!({"v":"ck-secret-use-envelope/v1","decision":"delete","duration":"none",
            "device_fingerprint":"0".repeat(32),"issued_at_ms":DESKTOP_SAMPLE_TIME_MS,
            "grant_expires_at_ms":request["expires_at_ms"],
            "items":[{"request_id":request["request_id"],"statement_sha256":hex_of(&statement)}]})
    }

    fn unsigned_commit(envelope: &serde_json::Value) -> serde_json::Value {
        json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(serde_json::to_vec(envelope).unwrap())})
    }

    async fn phone_delete(rig: &Rig, params: &serde_json::Value) -> serde_json::Value {
        let secret_phone::PhoneAnswer::Reply(reply) = rig.phone_with_params(secret_phone::DELETE_OP, params).await else {
            panic!("expected a phone delete response");
        };
        reply
    }

    fn signed_phone_delete(mut envelope: serde_json::Value) -> serde_json::Value {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        envelope["device_fingerprint"] = json!(PHONE_FP);
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let signature: Signature = SigningKey::from_slice(&[21; 32]).unwrap().sign(&bytes);
        json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(bytes),
            "signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
    }

    fn signed_delete_batch(first: &serde_json::Value, second: &serde_json::Value) -> serde_json::Value {
        let mut batch = first.clone();
        batch["items"].as_array_mut().unwrap().push(second["items"][0].clone());
        batch["items"].as_array_mut().unwrap().sort_by_cached_key(|item| item["request_id"].as_str().unwrap().to_owned());
        signed_phone_delete(batch)
    }

    #[tokio::test]
    async fn sync_change_sets_phone_v1_after_box_refuses_a_whole_batch() {
        use credentials_core::store::{SyncApplyOutcome, SyncReadContext};

        let rig = Rig::new(238).await;
        let local_request = result(&desktop_delete_setup(&rig).await);
        rig.register_sample_phone().await;
        rig.store.set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet)).unwrap();
        let put = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, sudo_put_params("root")).await;
        assert_eq!(result(&put)["status"], "stored");
        let unsynced = phone_delete(&rig, &json!({"name":"desktop-sudo"})).await;
        let local_envelope = delete_envelope(&local_request);
        let unsynced_envelope = delete_envelope(&unsynced);
        let batch = signed_delete_batch(&unsynced_envelope, &local_envelope);

        let box_id = "cccccccccccccccccccccccccccccccc";
        let sender = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let list = json!({"kind":"list","generation":"1","items":[],"notes":[],
            "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
        assert_eq!(rig.store.apply_verified_sync_list(&SyncReadContext {
            fingerprint:sender, stream_key:"fixture", writer_box:sender, own_box:box_id, generation:1,
        }, &serde_json::to_vec(&list).unwrap()).unwrap(), SyncApplyOutcome::Applied);
        let prepared = phone_delete(&rig, &json!({"name":DESKTOP_SECRET_NAME})).await;
        rig.db().execute("UPDATE secret_phone_observations SET observed_at_ms=0 WHERE fingerprint=?1", [PHONE_FP]).unwrap();
        let audit = rig.store.audit_tip().unwrap();
        let refusal = phone_delete(&rig, &batch).await;
        assert_eq!(refusal, credentials_core::agent_secret::SecretError::StatementOutdated.body());
        assert_delete_counts(&rig, (2, 1, 3, 0));
        assert_eq!(rig.store.audit_tip().unwrap(), audit);
        let observed_at_ms: i64 = rig.db().query_row("SELECT observed_at_ms FROM secret_phone_observations WHERE fingerprint=?1", [PHONE_FP], |r| r.get(0)).unwrap();
        assert_eq!(observed_at_ms, 0);
        let (notes, retired): (i64, i64) = rig.db().query_row(
            "SELECT (SELECT count(*) FROM sync_replace_notes), (SELECT count(*) FROM sync_retired_items)",
            [], |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!((notes, retired), (0, 0));

        // Admission is checked first: an unattested build or a signature from
        // another key keeps its own refusal for the same synced batch.
        let unattested = secret_phone::serve_with_lookup(Arc::clone(&rig.store), PHONE_FP, None, secret_phone::DELETE_OP, &batch,
            tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE, async { Some(paired_devices()) }).await;
        let secret_phone::PhoneAnswer::Reply(unattested) = unattested else { panic!("expected a phone reply") };
        assert_eq!(unattested, credentials_core::agent_secret::SecretError::PhoneNotAttested.body());
        let mut forged = batch.clone();
        {
            use p256::ecdsa::{signature::Signer, Signature, SigningKey};
            let bytes = URL_SAFE_NO_PAD.decode(batch["envelope_b64url"].as_str().unwrap()).unwrap();
            let signature: Signature = SigningKey::from_slice(&[22; 32]).unwrap().sign(&bytes);
            forged["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()));
        }
        let forged = phone_delete(&rig, &forged).await;
        assert_eq!(forged, credentials_core::agent_secret::SecretError::ApprovalInvalid.body());
        assert_delete_counts(&rig, (2, 1, 3, 0));

        let unsynced_reply = phone_delete(&rig, &signed_phone_delete(unsynced_envelope)).await;
        assert_eq!(unsynced_reply["results"][0]["outcome"], "granted");
        let mut statement: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD.decode(prepared["statement_b64url"].as_str().unwrap()).unwrap(),
        ).unwrap();
        assert_eq!(statement["v"], "ck-secret-delete-statement/v2");
        assert_eq!(statement["all_computers"], true);
        assert_eq!(statement["items"].as_array().unwrap().len(), 1);
        let row: String = rig.db().query_row("SELECT item_id FROM sync_owned_items WHERE domain='secret' AND name=?1", [DESKTOP_SECRET_NAME], |r| r.get(0)).unwrap();
        assert_eq!(statement["items"], json!([{"item_id":row,"version":1}]));
        let reply = phone_delete(&rig, &signed_phone_delete(delete_envelope(&prepared))).await;
        assert_eq!(reply["results"][0]["outcome"], "granted");

        // These are the fields generated at runtime that change across recordings.
        statement["request_id"] = json!("01HF7YAT000000000000000001");
        statement["secret"]["incarnation"] = json!(DESKTOP_INCARNATION);
        statement["items"][0]["item_id"] = json!("11111111111111111111111111111111");
        let case = json!({"presigned_v1_mixed_batch":{"response":refusal},"v2_statement":statement});
        pin_phone_change_set("sync-change-sets-v1.1", &case, true);
        // The published v1 recording predates `statement_outdated` and keeps the
        // `not_found` it recorded for this batch.
        let mut legacy = case;
        let response = &mut legacy["presigned_v1_mixed_batch"]["response"];
        assert_eq!(response["error"]["code"], "statement_outdated");
        *response = credentials_core::agent_secret::SecretError::NotFound.body();
        pin_phone_change_set("sync-change-sets-v1", &legacy, false);
    }

    /// `emit` lets `CK_EMIT_SYNC_CHANGE_SET_FIXTURES` rewrite the file; the
    /// published v1 folder is compare-only.
    fn pin_phone_change_set(folder: &str, case: &serde_json::Value, emit: bool) {
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/fixtures").join(folder).join("phone.json");
        let bytes = format!("{}\n", serde_json::to_string_pretty(case).unwrap());
        if emit && std::env::var_os("CK_EMIT_SYNC_CHANGE_SET_FIXTURES").is_some() {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(std::fs::read(&path).unwrap(), bytes.as_bytes(), "{}", path.display());
        }
    }

    #[tokio::test]
    async fn sync_change_sets_desktop_v1_delete_after_box_asks_for_an_update() {
        use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
        let rig = Rig::new(240).await;
        let request = result(&desktop_delete_setup(&rig).await);
        let sender = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let list = json!({"kind":"list","generation":"1","items":[],"notes":[],
            "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
        assert_eq!(rig.store.apply_verified_sync_list(&SyncReadContext {
            fingerprint:sender, stream_key:"fixture", writer_box:sender, own_box:"cccccccccccccccccccccccccccccccc", generation:1,
        }, &serde_json::to_vec(&list).unwrap()).unwrap(), SyncApplyOutcome::Applied);
        let params = confirmed_commit(delete_envelope(&request));

        // Without desktop confirmation the route refuses before the statement.
        let reply = rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, params.clone()).await;
        assert_uniform_refusal(&reply);
        assert_delete_counts(&rig, (1, 1, 1, 0));

        let stand = confirm_on_desktop(&rig);
        let audit_with_switch = rig.store.read_audit(None).unwrap();
        let reply = rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, params).await;
        assert_eq!(result(&reply), credentials_core::agent_secret::SecretError::StatementOutdated.body());
        assert_delete_counts(&rig, (1, 1, 1, 0));
        assert_eq!(rig.store.read_audit(None).unwrap(), audit_with_switch);
        assert!(stand.requests.lock().unwrap().is_empty());

        // A fresh request issues the reviewed v2 statement, which deletes the secret.
        let fresh = result(&rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, json!({"name":DESKTOP_SECRET_NAME})).await);
        let statement: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD.decode(fresh["statement_b64url"].as_str().unwrap()).unwrap(),
        ).unwrap();
        assert_eq!(statement["v"], "ck-secret-delete-statement/v2");
        let reply = rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, confirmed_commit(delete_envelope(&fresh))).await;
        assert_eq!(result(&reply)["results"][0]["outcome"], "granted");
    }

    #[tokio::test]
    async fn sync_change_sets_phone_peer_edit_refuses_batch_until_old_request_expires() {
        use credentials_core::{agent_secret::{deposit_plaintext, SecretMaterial}, store::{SyncApplyOutcome, SyncReadContext}};
        let rig = Rig::new(239).await;
        secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(DESKTOP_SAMPLE_TIME_MS));
        rig.bind_direct(Some(DESKTOP_APP)).await;
        rig.set_self(SELF_MEMBER);
        rig.register_sample_phone().await;
        rig.store.set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet)).unwrap();
        let put = rig.route(DESKTOP_CHANNEL, OP_OPERATOR_OP, sudo_put_params("root")).await;
        assert_eq!(result(&put)["status"], "stored");

        let apply = |generation: u64, key: &[u8]| {
            let owner = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            let material = deposit_plaintext(&SecretMaterial::ApiKey(key.to_vec().into()));
            let list = json!({"kind":"list","generation":generation.to_string(),"items":[{
                "item_id":"11111111111111111111111111111111","owner":owner,"created_at_ms":DESKTOP_SAMPLE_TIME_MS,
                "name":{"domain":"secret","id":DESKTOP_SECRET_NAME},"version":generation,
                "value":{"kind":"agent_api_key","scope":{"host":"x.test","path_prefix":"/demo","location":"authorization_bearer"},
                    "material":base64::engine::general_purpose::STANDARD.encode(material.expose())}
            }],"notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
            assert_eq!(rig.store.apply_verified_sync_list(&SyncReadContext {
                fingerprint:owner, stream_key:"fixture", writer_box:owner, own_box:"cccccccccccccccccccccccccccccccc", generation,
            }, &serde_json::to_vec(&list).unwrap()).unwrap(), SyncApplyOutcome::Applied);
        };
        apply(1, b"fixture-phone-one");
        let current_incarnation = || rig.db().query_row("SELECT incarnation FROM agent_secrets WHERE name=?1", [DESKTOP_SECRET_NAME], |r| r.get::<_, String>(0)).unwrap();
        let old_incarnation = current_incarnation();
        let prompt = phone_delete(&rig, &json!({"name":DESKTOP_SECRET_NAME})).await;
        let sibling = phone_delete(&rig, &json!({"name":"desktop-sudo"})).await;
        let batch = signed_delete_batch(&delete_envelope(&sibling), &delete_envelope(&prompt));
        apply(2, b"fixture-phone-two");
        let new_incarnation = current_incarnation();
        assert_ne!(new_incarnation, old_incarnation);
        assert_delete_counts(&rig, (2, 0, 2, 0));
        let audit = rig.store.audit_tip().unwrap();
        let refused = phone_delete(&rig, &batch).await;
        assert_eq!(refused, json!({"error":{"code":"not_found","class":"permanent"}}));
        assert_eq!(rig.store.audit_tip().unwrap(), audit);
        assert_eq!(current_incarnation(), new_incarnation);
        assert_delete_counts(&rig, (2, 0, 2, 0));

        secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(prompt["expires_at_ms"].as_i64().unwrap()));
        let fresh = phone_delete(&rig, &json!({"name":DESKTOP_SECRET_NAME})).await;
        assert_eq!(fresh["status"], "approval_required");
        assert_ne!(fresh["request_id"], prompt["request_id"]);
        assert_delete_counts(&rig, (2, 0, 1, 0));
    }

    /// The Desktop Secrets page asks for the same delete statement as the phone. A synced
    /// name whose computers hold different values gets no statement; one whose computers
    /// hold the same value gets a statement naming every version, and it can be granted.
    #[tokio::test]
    async fn desktop_secrets_delete_statement_refuses_differing_synced_values() {
        use credentials_core::{agent_secret::{deposit_plaintext, SecretMaterial}, store::{SyncApplyOutcome, SyncReadContext}};
        for (seed, studio_key) in [(241, &b"fixture-studio"[..]), (242, &b"fixture-laptop"[..])] {
            let rig = Rig::new(seed).await;
            secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(DESKTOP_SAMPLE_TIME_MS));
            rig.bind_direct(Some(DESKTOP_APP)).await;
            rig.set_self(SELF_MEMBER);
            let publish = |owner: &str, item_id: &str, key: &[u8]| {
                let material = deposit_plaintext(&SecretMaterial::ApiKey(key.to_vec().into()));
                let list = json!({"kind":"list","generation":"1","items":[{
                    "item_id":item_id,"owner":owner,"created_at_ms":DESKTOP_SAMPLE_TIME_MS,
                    "name":{"domain":"secret","id":DESKTOP_SECRET_NAME},"version":1,
                    "value":{"kind":"agent_api_key","scope":{"host":"x.test","path_prefix":"/demo","location":"authorization_bearer"},
                        "material":base64::engine::general_purpose::STANDARD.encode(material.expose())}
                }],"notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
                assert_eq!(rig.store.apply_verified_sync_list(&SyncReadContext {
                    fingerprint:owner, stream_key:"fixture", writer_box:owner, own_box:"cccccccccccccccccccccccccccccccc", generation:1,
                }, &serde_json::to_vec(&list).unwrap()).unwrap(), SyncApplyOutcome::Applied);
            };
            publish("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "11111111111111111111111111111111", b"fixture-laptop");
            publish("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "22222222222222222222222222222222", studio_key);
            let reply = result(&rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, json!({"name":DESKTOP_SECRET_NAME})).await);
            if studio_key == b"fixture-studio" {
                assert_eq!(reply, credentials_core::agent_secret::SecretError::SyncConflictUnresolved.body());
                assert_delete_counts(&rig, (1, 0, 0, 0));
                continue;
            }
            let statement: serde_json::Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD.decode(reply["statement_b64url"].as_str().unwrap()).unwrap(),
            ).unwrap();
            assert_eq!(statement["items"], json!([
                {"item_id":"11111111111111111111111111111111","version":1},
                {"item_id":"22222222222222222222222222222222","version":1},
            ]));
            confirm_on_desktop(&rig);
            let commit = rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, confirmed_commit(delete_envelope(&reply))).await;
            assert_eq!(result(&commit)["results"][0]["outcome"], "granted");
            let remaining: i64 = rig.db().query_row("SELECT count(*) FROM agent_secrets", [], |r| r.get(0)).unwrap();
            assert_eq!(remaining, 0);
        }
    }

    fn assert_delete_counts(rig: &Rig, expected: (i64, i64, i64, i64)) {
        let counts = rig.db().query_row(
            "SELECT (SELECT count(*) FROM agent_secrets), (SELECT count(*) FROM secret_grants),
             (SELECT count(*) FROM secret_pending_requests), (SELECT count(*) FROM secret_approval_replies)",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).unwrap();
        assert_eq!(counts, expected);
    }

    async fn desktop_delete_setup(rig: &Rig) -> Frame {
        secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(DESKTOP_SAMPLE_TIME_MS));
        rig.bind_direct(Some(DESKTOP_APP)).await;
        rig.set_self(SELF_MEMBER);
        rig.put_desktop_key().await;
        rig.add_desktop_grant();
        let reply = rig.route(DESKTOP_CHANNEL, secret_phone::DELETE_OP, json!({"name":DESKTOP_SECRET_NAME})).await;
        assert_eq!(result(&reply)["status"], "approval_required");
        assert_delete_counts(rig, (1, 1, 1, 0));
        reply
    }

    #[tokio::test]
    async fn desktop_secrets_delete_statement_matches_phone() {
        let rig = Rig::new(231).await;
        let reply = desktop_delete_setup(&rig).await;
        rig.register_sample_phone().await;
        let method = secret_phone::DELETE_OP;
        rig.assert_phone_parity(method, &json!({"name":DESKTOP_SECRET_NAME}), &reply).await;
        for (params, error) in [
            (json!({"name":"missing"}), "not_found"),
            (json!({"name":"bad name"}), "invalid_params"),
        ] {
            let reply = rig.route(DESKTOP_CHANNEL, method, params.clone()).await;
            let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(if error == "not_found" { &body["result"]["error"]["code"] } else { &body["code"] }, error);
            rig.assert_phone_parity(method, &params, &reply).await;
        }
        let remote = Rig::new(232).await;
        remote.bind_direct(Some(DESKTOP_APP)).await;
        remote.set_self(SELF_MEMBER);
        remote.set_home(Some(HOME_MEMBER));
        let params = json!({"name":DESKTOP_SECRET_NAME});
        let reply = remote.route(DESKTOP_CHANNEL, method, params.clone()).await;
        assert_eq!(result(&reply)["error"]["code"], "secret_home_elsewhere");
        remote.assert_phone_parity(method, &params, &reply).await;
        pin_secrets_case("delete.statement.refused.not-home", method, params, &reply);
    }

    #[tokio::test]
    async fn desktop_secrets_delete_confirmed_commit_removes_secret_and_replays() {
        let rig = Rig::new(233).await;
        let request = result(&desktop_delete_setup(&rig).await);
        let method = secret_phone::DELETE_OP;
        let envelope = delete_envelope(&request);
        let stand = confirm_on_desktop(&rig);
        // `delete_envelope` names no computer: its fingerprint is all zeros.
        for fingerprint in [PHONE_FP.to_owned(), "0".repeat(32)] {
            let mut wrong = envelope.clone();
            wrong["device_fingerprint"] = json!(fingerprint);
            let reply = rig.route(DESKTOP_CHANNEL, method, unsigned_commit(&wrong)).await;
            assert_eq!(result(&reply)["error"]["code"], "approval_invalid");
        }
        assert_delete_counts(&rig, (1, 1, 1, 0));
        assert!(stand.requests.lock().unwrap().is_empty());

        let params = confirmed_commit(envelope);
        let reply = rig.route(DESKTOP_CHANNEL, method, params.clone()).await;
        assert_eq!(result(&reply), json!({"results":[{"request_id":request["request_id"],"outcome":"granted"}]}));
        assert_delete_counts(&rig, (0, 0, 0, 1));
        let audit = rig.store.read_audit(None).unwrap();
        let entry = audit.last().unwrap();
        assert_eq!(entry.op, AuditOp::SecretDelete.as_str());
        assert_eq!(entry.actor, format!("desktop_confirmed:{SELF_MEMBER}"));
        let replay = rig.route(DESKTOP_CHANNEL, method, params).await;
        assert_eq!(replay.header.ty, FrameType::Response);
        assert_eq!(replay.body, reply.body);
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
        assert_delete_counts(&rig, (0, 0, 0, 1));
        assert_eq!(stand.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn desktop_secrets_delete_without_confirmation_refuses_and_preserves_rows() {
        let rig = Rig::new(234).await;
        let method = secret_phone::DELETE_OP;
        let request = result(&desktop_delete_setup(&rig).await);
        // Fix the two random identifiers in the fixture, not in the recorded reply.
        // The real handler reuses a live statement and validates its bytes on commit.
        let mut statement: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD.decode(request["statement_b64url"].as_str().unwrap()).unwrap(),
        ).unwrap();
        statement["request_id"] = json!(DESKTOP_DELETE_ID);
        statement["secret"]["incarnation"] = json!(DESKTOP_INCARNATION);
        let bytes = serde_json::to_vec(&statement).unwrap();
        let mut db = rig.db();
        let tx = db.transaction().unwrap();
        credentials_core::test_support::secret_fixtures::pin_incarnation(
            &tx, DESKTOP_SECRET_NAME, DESKTOP_INCARNATION, None,
        ).unwrap();
        assert_eq!(tx.execute("UPDATE secret_grants SET incarnation=?1", [DESKTOP_INCARNATION]).unwrap(), 1);
        assert_eq!(tx.execute(
            "UPDATE secret_pending_requests SET request_id=?1, incarnation=?2, statement_bytes=?3, statement_sha256=?4",
            rusqlite::params![DESKTOP_DELETE_ID, DESKTOP_INCARNATION, bytes, hex_of(&bytes)],
        ).unwrap(), 1);
        tx.commit().unwrap();

        let name = json!({"name":DESKTOP_SECRET_NAME});
        let reply = rig.route(DESKTOP_CHANNEL, method, name.clone()).await;
        let request = result(&reply);
        assert_eq!(request["request_id"], DESKTOP_DELETE_ID);
        pin_secrets_case("delete.statement", method, name, &reply);

        let params = unsigned_commit(&delete_envelope(&request));
        let audit = rig.store.read_audit(None).unwrap();
        let reply = rig.route(DESKTOP_CHANNEL, method, params.clone()).await;
        assert_uniform_refusal(&reply);
        assert_delete_counts(&rig, (1, 1, 1, 0));
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
        pin_secrets_case("delete.commit.refused.setting-off", method, params, &reply);

        confirm_on_desktop(&rig);
        let reply = rig.route(DESKTOP_CHANNEL, method, confirmed_commit(delete_envelope(&request))).await;
        assert_eq!(result(&reply), json!({"results":[{"request_id":DESKTOP_DELETE_ID,"outcome":"granted"}]}));
        assert_delete_counts(&rig, (0, 0, 0, 1));
    }

    #[tokio::test]
    async fn desktop_secrets_unstamped_direct_route_is_refused() {
        let rig = Rig::new(235).await;
        rig.bind_direct(None).await;
        confirm_on_desktop(&rig);
        for (case, method, params) in [
            ("list", secret_phone::LIST_OP, json!({})),
            ("put", OP_OPERATOR_OP, put_params()),
            ("revoke", OP_OPERATOR_OP, json!({"op":"admin.secret_revoke_grant","v":2,"grant_id":DESKTOP_GRANT})),
            ("delete.statement", secret_phone::DELETE_OP, json!({"name":DESKTOP_SECRET_NAME})),
            ("delete.commit", secret_phone::DELETE_OP, unsigned_commit(&json!({
                "v":"ck-secret-use-envelope/v1","decision":"delete","duration":"none",
                "device_fingerprint":"0".repeat(32),"issued_at_ms":DESKTOP_SAMPLE_TIME_MS,
                "grant_expires_at_ms":DESKTOP_SAMPLE_TIME_MS + 600_000,
                "items":[{"request_id":DESKTOP_DELETE_ID,"statement_sha256":"00".repeat(32)}],
            }))),
        ] {
            let reply = rig.route(DESKTOP_CHANNEL, method, params.clone()).await;
            assert_operator_carrier_required(reply.header.ty, &reply.body, method);
            let malformed = rig.route(DESKTOP_CHANNEL, method, json!(false)).await;
            assert_eq!(malformed.header.ty, reply.header.ty, "{case}");
            assert_eq!(malformed.body, reply.body, "{case}");
            pin_secrets_case(&format!("{case}.refused.unstamped"), method, params, &reply);
        }
        assert_delete_counts(&rig, (0, 0, 0, 0));
    }
}
