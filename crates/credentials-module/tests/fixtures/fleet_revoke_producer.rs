use std::{collections::BTreeMap, sync::atomic::AtomicU64};

use super::*;
use crate::{
    admin_surface::AdminSurface,
    limiter::{Caps, FetchLimiter},
};
use base64::engine::general_purpose::STANDARD;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    admin_auth::AdminMacKey,
    fleet::RECORD_KEY_ID,
    recovery::{recover::RecoveryPreflight, RecoveryKey},
};

const CINGULATE: u16 = 82;
pub(super) const CALLOSUM: u16 = 83;
const GRANT_AT: u64 = 1_700_000_000_000;
const REPLACEMENT_AT: u64 = GRANT_AT + 1_000;
const REVOKE_AT: i64 = 1_700_000_002_000;
const REVOKE_ID: &str = "00000000000000000000000000000003";
const OTHER_FLEET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) type Cases = BTreeMap<&'static str, Value>;

pub(super) struct Routes {
    surface: Arc<ReadSurface>,
    pub(super) admin: Arc<AdminSurface>,
}

impl Routes {
    pub(super) fn new(surface: Arc<ReadSurface>, admin: Arc<AdminSurface>) -> Self {
        Self::without_machine(ready_surface(surface), admin)
    }

    /// For a surface that hasn't been told this computer's id.
    pub(super) fn without_machine(surface: Arc<ReadSurface>, admin: Arc<AdminSurface>) -> Self {
        for (channel, module) in [(CINGULATE, "cingulate"), (CALLOSUM, "callosum")] {
            admin.record_bind_at(
                channel,
                1,
                Principal::Reserved {
                    module_id: module.into(),
                },
                "",
            );
        }
        Self { surface, admin }
    }

    async fn dispatch(&self, channel: u16, method: &str, params: Value) -> (FrameType, Value) {
        let (frame, bytes) =
            routed_reply(&self.surface, &self.admin, channel, method, params).await;
        (frame, serde_json::from_slice(&bytes).unwrap())
    }

    pub(super) async fn capture(
        &self,
        cases: &mut Cases,
        name: &'static str,
        channel: u16,
        method: &str,
        params: Value,
    ) -> Value {
        let (frame, reply) = self.dispatch(channel, method, params.clone()).await;
        let reply_frame = match frame {
            FrameType::Response => "response",
            FrameType::Error => "error",
            _ => panic!("unexpected reply frame for {name}: {frame:?}"),
        };
        assert!(cases
            .insert(
                name,
                json!({
                    "request": {"method":method,"params":params},
                    "reply_frame": reply_frame,
                    "reply": reply,
                })
            )
            .is_none());
        reply
    }

    async fn deliver(&self, container: &[u8], at: u64) {
        let (frame, reply) = TEST_NOW_MS
            .scope(
                Arc::new(AtomicU64::new(at)),
                self.dispatch(CALLOSUM, DELIVER, params(container)),
            )
            .await;
        assert_eq!(frame, FrameType::Response);
        assert_eq!(reply, wrap_result(json!({})));
    }
}

fn stub_callosum(
    routes: &Routes,
    db: &Path,
    phone: &SigningKey,
) -> mpsc::UnboundedReceiver<RouteCall> {
    let devices = json!({"devices":[phone_row(db, 1, phone)]});
    routes.surface.fleet_carrier.set_test_book(
        &routes.surface,
        &fixture_watch_book(&routes.surface, &devices, &json!({"peers":[]})),
    );
    let (out, calls) = mpsc::unbounded_channel();
    assert!(routes
        .surface
        .fleet_carrier
        .stub
        .set(Arc::new(move |call| {
            let reply = match call.request["method"].as_str().unwrap() {
                keybook::DEVICES => devices.clone(),
                keybook::PEERS => json!({"peers":[]}),
                REPORT => json!({"queued":true}),
                lifecycle::REVOKE_SIGN => {
                    let reply =
                        json!({"queued":true,"record_id":call.request["params"]["record"]["id"]});
                    out.send(call).unwrap();
                    reply
                }
                _ => panic!("unexpected Callosum request"),
            };
            Box::pin(std::future::ready(Ok(reply)))
        }))
        .is_ok());
    calls
}

pub(super) fn install_signing_key(store: &EncryptedStore) {
    // PKCS#8 v1 Ed25519 wrapping for a fixed, test-only 32-byte seed.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend([7; 32]);
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        STANDARD.encode(der)
    );
    store
        .create(
            RECORD_KEY_ID,
            &VaultRecord::new_static(CredentialKind::SigningKey, "test", pem.into_bytes(), None),
        )
        .unwrap();
}

#[tokio::test]
async fn fleet_revoke_producer_samples_are_pinned() {
    let mut cases = Cases::new();
    let (surface, admin, store, db, _root) = scoped_rig_with_db(237);
    let routes = Routes::new(surface, admin);
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    install_signing_key(&store);
    let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let mut calls = stub_callosum(&routes, &db, &phone);
    let request = store.test_fleet_catch_up_question(FLEET).unwrap();
    store
        .record_fleet_caught_up(Some(FLEET), 1, Some(&request))
        .unwrap();

    let (original, container) = fixtures::device_grant(
        fixtures::grant_input(format!("{:032x}", 1), MACHINE),
        FLEET,
        GRANT_AT,
        GRANT_AT + 60_000,
        &phone,
    );
    routes.deliver(&container, GRANT_AT).await;
    let applied = routes
        .capture(
            &mut cases,
            "list_applied",
            CINGULATE,
            "permissions.list",
            json!({}),
        )
        .await;
    let first = only_row(&applied);
    assert_eq!(first["fleet"]["grant_id"], original.id);
    assert_eq!(first["fleet"]["computers"], json!([MACHINE]));

    let mut input = fixtures::grant_input(format!("{:032x}", 2), MACHINE);
    input.replaces.push(original.id);
    let (replacement, bytes) = fixtures::device_grant(
        input,
        FLEET,
        REPLACEMENT_AT,
        REPLACEMENT_AT + 60_000,
        &phone,
    );
    routes.deliver(&bytes, REPLACEMENT_AT).await;
    let replaced = routes
        .capture(
            &mut cases,
            "list_replaced",
            CINGULATE,
            "permissions.list",
            json!({}),
        )
        .await;
    let row = only_row(&replaced);
    assert_eq!(row["id"], first["id"]);
    assert_eq!(row["fleet"]["grant_id"], replacement.id);

    let id = row["id"].as_str().unwrap();
    assert!(id.starts_with("fleet:"));
    for (name, outcome) in [("revoke", "revoked"), ("revoke_repeated", "not_found")] {
        let reply = routes
            .capture(
                &mut cases,
                name,
                CINGULATE,
                "permissions.revoke",
                json!({"id":id}),
            )
            .await;
        assert_eq!(reply, wrap_result(json!({"outcome":outcome})));
    }

    // With no machine ID configured on the admin surface, the route leaves an
    // unbuilt intent. Fix only its random ID and wall-clock time before the
    // real sender builds, persists and submits the canonical record.
    let conn = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(conn.execute(
        "UPDATE fleet_local_revoke_intents SET record_id = ?1, issued_at_ms = ?2 WHERE state = 'unbuilt'",
        rusqlite::params![REVOKE_ID, REVOKE_AT],
    ).unwrap(), 1);
    {
        let mut sender = std::pin::pin!(Carrier::run_revokes(
            Arc::clone(&routes.surface),
            None,
            RETRY_INTERVAL
        ));
        completed_revoke_pass(sender.as_mut(), &routes.surface).await;
        // The commit of the removal left a wake behind, so the sender goes straight on to a
        // second pass and can stop while it holds the carrier's lock. Nobody polls it any
        // more, so it has to be dropped before the signing requests below wait for that lock.
    }
    let call = calls.try_recv().unwrap();
    assert_eq!(
        call.target,
        crate::federation::management_surface("callosum")
    );
    assert_eq!(call.request["method"], lifecycle::REVOKE_SIGN);
    let record = &call.request["params"]["record"];
    assert_eq!(
        record["cancels"],
        json!([{"grant_id":replacement.id,"row_key":row["fleet"]["row_key"]}])
    );
    let canonical: Vec<u8> = conn.query_row(
        "SELECT record FROM fleet_local_revoke_intents WHERE record_id = ?1 AND state = 'accepted'",
        [REVOKE_ID], |row| row.get(0),
    ).unwrap();
    assert_eq!(serde_json::to_vec(record).unwrap(), canonical);
    cases.insert("outbound_revoke_sign", json!({"request": call.request}));

    capture_signing(&routes, &mut cases, record, &canonical).await;
    capture_recovery(&mut cases, &phone, &container, &applied).await;
    pin_cases(&cases, "fleet-revoke-v1", "CK_EMIT_FLEET_REVOKE_VECTORS");
}

fn only_row(reply: &Value) -> &Value {
    let grants = reply["result"]["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 1);
    &grants[0]
}

async fn capture_signing(routes: &Routes, cases: &mut Cases, record: &Value, canonical: &[u8]) {
    let reply = routes
        .capture(
            cases,
            "sign_revoke",
            CALLOSUM,
            RECORD_SIGN,
            json!({
                "record_b64url": URL_SAFE_NO_PAD.encode(canonical),
            }),
        )
        .await;
    assert_eq!(
        reply["result"]["signer"],
        json!({"key":"computer","box_id":MACHINE})
    );
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(reply["result"]["signature_b64url"].as_str().unwrap())
            .unwrap()
            .len(),
        64
    );

    for (code, field, value) in [
        ("revoke_not_addressed", "computers", json!([PEER])),
        ("fleet_mismatch", "fleet_id", json!(OTHER_FLEET)),
        // The signing handler runs on a blocking worker with the real wall clock.
        (
            "issued_in_future",
            "issued_at_ms",
            json!(4_102_444_800_000u64),
        ),
        (
            "revoke_not_requested",
            "id",
            json!("00000000000000000000000000000004"),
        ),
    ] {
        let mut wrong = record.clone();
        wrong[field] = value;
        let reply = routes
            .capture(
                cases,
                code,
                CALLOSUM,
                RECORD_SIGN,
                json!({
                    "record_b64url": URL_SAFE_NO_PAD.encode(serde_json::to_vec(&wrong).unwrap()),
                }),
            )
            .await;
        assert_eq!(
            reply,
            wrap_result(json!({"error":{"code":code,"class":"permanent"}}))
        );
    }
}

async fn capture_recovery(
    cases: &mut Cases,
    phone: &SigningKey,
    container: &[u8],
    applied: &Value,
) {
    let (surface, admin, store, db, root) = scoped_rig_with_db(236);
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    let recovery_key = RecoveryKey::new([67; 32]);
    let data_dir = root.canonicalize().unwrap();
    store
        .publish_recovery_wrap(&data_dir, &recovery_key)
        .unwrap();
    drop((surface, admin, store));

    let (store, key, _) = RecoveryPreflight::open(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_str().unwrap().into(),
        },
    })
    .unwrap()
    .authenticate(recovery_key)
    .unwrap()
    .commit()
    .unwrap();
    let store = Arc::new(store);
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        vec![],
        Arc::new(crate::test_support::NoHttp),
    ));
    let admin = AdminSurface::new(
        Arc::clone(&engine),
        AdminMacKey::derive(&key),
        credentials_core::vault_id_for(&data_dir).unwrap(),
        key.key_id(),
    );
    let surface = ReadSurface::new(engine, FetchLimiter::new(Caps::default()));
    let routes = Routes::new(Arc::new(surface), Arc::new(admin));
    let _calls = stub_callosum(&routes, &db, phone);
    routes.deliver(container, GRANT_AT).await;

    let conn = rusqlite::Connection::open(&db).unwrap();
    let paused = || {
        conn.query_row(
            "SELECT paused FROM fleet_paused_fleets WHERE fleet_id = ?1",
            [FLEET],
            |row| row.get::<_, bool>(0),
        )
        .unwrap()
    };
    assert!(paused());
    let reply = routes
        .capture(
            cases,
            "list_paused",
            CINGULATE,
            "permissions.list",
            json!({}),
        )
        .await;
    let mut waiting = applied.clone();
    for row in waiting["result"]["grants"].as_array_mut().unwrap() {
        row["problem"] = json!({
            "reason": "catching_up",
            "text": "Doesn't count yet: this computer is still catching up with your other \
                     computers. Until then, requests wait.",
        });
    }
    assert_eq!(reply, waiting);

    let reply = routes
        .capture(
            cases,
            "caught_up_other_fleet",
            CALLOSUM,
            CAUGHT_UP,
            json!({"through":41,"fleet_id":OTHER_FLEET}),
        )
        .await;
    assert_eq!(reply, wrap_result(json!({})));
    assert!(paused());
    assert_eq!(store.fleet_last_caught_up(OTHER_FLEET).unwrap(), None);

    let reply = routes
        .capture(
            cases,
            "caught_up_malformed",
            CALLOSUM,
            CAUGHT_UP,
            json!({"through":42,"fleet_id":"not-a-fleet-id"}),
        )
        .await;
    assert_eq!(reply["code"], "invalid_params");
    assert_eq!(cases["caught_up_malformed"]["reply_frame"], "error");
    assert!(paused());
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), None);

    let reply = routes
        .capture(
            cases,
            "caught_up_current",
            CALLOSUM,
            CAUGHT_UP,
            json!({"through":43,"fleet_id":FLEET}),
        )
        .await;
    assert_eq!(reply, wrap_result(json!({})));
    assert!(paused());
    let request = store.test_fleet_catch_up_question(FLEET).unwrap();
    let (frame, correlated) = routes
        .dispatch(
            CALLOSUM,
            CAUGHT_UP,
            json!({"through":43,"fleet_id":FLEET,"request":request}),
        )
        .await;
    assert_eq!(frame, FrameType::Response);
    assert_eq!(correlated, wrap_result(json!({})));
    assert!(!paused());
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), Some(43));
}

pub(super) fn pin_cases(cases: &Cases, set: &str, emit: &str) {
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures")
    .join(set);
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    let sums = format!("{}  cases.json\n", fingerprint(bytes.as_bytes()));
    for (name, expected) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        let path = dir.join(name);
        if std::env::var(emit).as_deref() == Ok("1") {
            std::fs::write(path, expected).unwrap();
        } else {
            let actual = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            assert!(
                actual == expected.as_bytes(),
                "{} differs from the producer output",
                path.display()
            );
        }
    }
}
