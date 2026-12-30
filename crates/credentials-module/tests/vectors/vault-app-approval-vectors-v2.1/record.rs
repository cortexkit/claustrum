//! Records paired approvals of saved keys, connect references and ordinary flow secrets.

use super::*;
use crate::secret_use::{serve_flow_approval, UseAnswer};
use credentials_core::{
    catalog::PROVIDER_CATALOG,
    record::{CredentialKind, VaultRecord},
};
use subc_protocol::Principal;

const SET: &str = "vault-app-approval-vectors-v2.1";
const ASK: &str = "secret.request_flow_approval";
const APPROVE: &str = "secret.approve";
const LIST: &str = "secret.list";

#[derive(Clone, Copy)]
enum Approver {
    Desktop,
    Phone,
}

impl Approver {
    fn name(self) -> &'static str {
        match self {
            Self::Desktop => "paired_desktop",
            Self::Phone => "paired_phone",
        }
    }

    fn fingerprint(self) -> &'static str {
        match self {
            Self::Desktop => FP,
            Self::Phone => SC_FP,
        }
    }

    fn route(self) -> String {
        match self {
            Self::Desktop => ROUTE.into(),
            Self::Phone => format!("fed-phone:{SC_FP}"),
        }
    }

    fn signer(self) -> SigningKey {
        match self {
            Self::Desktop => signer(),
            Self::Phone => SigningKey::from_slice(&[0x78; 32]).unwrap(),
        }
    }

    fn registration(self) -> Value {
        register_params(
            self.signer()
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        )
    }

    fn roster(self) -> Value {
        match self {
            Self::Desktop => roster(
                Some(&digest(
                    self.signer()
                        .verifying_key()
                        .to_encoded_point(false)
                        .as_bytes(),
                )),
                PAIRING,
            ),
            Self::Phone => {
                json!({"devices":[{"class":"phone","fingerprint":SC_FP,"pairing_id":PAIRING}]})
            }
        }
    }

    async fn fixture(self) -> Fixture {
        let fixture = Fixture::new().await;
        if matches!(self, Self::Phone) {
            phone_attestation_bind(
                &fixture.rig.surface,
                &fixture.rig.admin,
                &fixture.rig.routes,
                7,
                1,
                Some(json!("production")),
            )
            .await;
        }
        fixture.answer_roster(self.roster());
        assert_eq!(
            fixture
                .send(REGISTER, &self.registration(), NOW, FrameType::Response)
                .await,
            json!({"result":{"status":"stored"}})
        );
        fixture
    }

    fn sign(self, mut envelope: Value) -> Value {
        if matches!(self, Self::Desktop) {
            return signed(envelope);
        }
        envelope.sort_all_objects();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let signature: Signature = self.signer().sign(&bytes);
        json!({"envelope_b64url": URL_SAFE_NO_PAD.encode(bytes),
            "signature_b64url": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
    }
}

#[derive(Clone, Copy)]
enum Item {
    Credential,
    Connect,
    Ordinary,
    OtherCredential,
}

impl Item {
    fn request_id(self) -> String {
        format!("01HF7YAT00{:016}", self as u8 + 1)
    }

    fn tag(self) -> &'static str {
        match self {
            Self::Credential | Self::OtherCredential => "ck-secret-flow-credential-statement/v1",
            Self::Connect => "ck-secret-flow-connect-statement/v1",
            Self::Ordinary => "ck-secret-flow-statement/v1",
        }
    }

    fn params(self, f: &Fixture) -> Value {
        let mut params = json!({"flow":{"flow_id":"daily-fetch","version":7,
            "code_hash":"0123456789abcdef".repeat(4),"install_id":"install-A"}, "methods":["GET"]});
        let (name, host, path): (String, String, String) = match self {
            Self::Credential | Self::OtherCredential => {
                let row = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
                let other = matches!(self, Self::OtherCredential);
                let id = if other {
                    format!("{}:other", row.default_id)
                } else {
                    row.default_id.into()
                };
                let material = if other {
                    b"inert sample B"
                } else {
                    b"inert sample A"
                };
                let store = &f.rig.store;
                store
                    .create(
                        &id,
                        &VaultRecord::new_static(
                            CredentialKind::ApiKey,
                            "fixture",
                            material.to_vec(),
                            None,
                        ),
                    )
                    .unwrap();
                store.force_credential_incarnation_for_test(
                    &id,
                    if other {
                        "00000000000000000000000000000012"
                    } else {
                        "00000000000000000000000000000011"
                    },
                );
                params["credential"] = json!(id);
                ("saved-key".into(), row.hosts[0].into(), "/v1".into())
            }
            Self::Connect => {
                let row = PROVIDER_CATALOG.api_key_provider("anthropic").unwrap();
                params["provider"] = json!(row.key);
                params["connect_ref"] = json!("daily-fetch-connect");
                ("connect-key".into(), row.hosts[0].into(), "/v1".into())
            }
            Self::Ordinary => {
                let phone = sample_case(
                    crate::tests::SECRET_FLOW_CONTRACT_VECTORS.as_bytes(),
                    "vectors",
                    "case",
                    "flow-version",
                );
                let (fixed, statement) = phone["statements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find_map(|fixed| {
                        let statement: Value =
                            serde_json::from_slice(&decode(&fixed["statement_b64url"])).unwrap();
                        (statement["secret"]["kind"] == "agent_api_key")
                            .then_some((fixed, statement))
                    })
                    .unwrap();
                let db = f.rig.db();
                let name = seed_secret_statement(&db, fixed, NOW);
                let host = statement["use"]["host"].as_str().unwrap();
                let prefix = statement["use"]["path_prefix"].as_str();
                let rule = agent_secret::SecretRule {
                    host: host.into(),
                    path_prefix: prefix.map(str::to_owned),
                    port: None,
                };
                // This fixture inserts a sealed row directly. Give its website a
                // local id so the newly filed request can review it and be reused.
                db.execute(
                    "INSERT INTO agent_secret_rules (incarnation, local_id, rule) VALUES (?1, ?2, ?3)",
                    rusqlite::params![statement["secret"]["incarnation"].as_str().unwrap(),
                        "00000000000000000000000000000001", serde_json::to_string(&rule).unwrap()],
                ).unwrap();
                (name, host.into(), prefix.unwrap_or("/").into())
            }
        };
        params["name"] = json!(name);
        params["target"] = json!({"scheme":"https","host":host,"path":path});
        params
    }

    fn request(self, f: &Fixture) -> Value {
        let params = self.params(f);
        let basal = Principal::Reserved {
            module_id: "basal".into(),
        };
        let ask = || {
            let UseAnswer::Reply(reply) =
                serve_flow_approval(&f.rig.store, Some(&basal), &params, || NOW)
            else {
                panic!("expected a flow request for {params}");
            };
            assert_eq!(reply["status"], "approval_required", "{params}: {reply}");
            reply
        };
        let generated = ask();
        let original_id = generated["request_id"].as_str().unwrap();
        let id = self.request_id();
        let bytes = decode(&generated["statement_b64url"]);
        let statement: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(statement["v"], self.tag());
        assert_eq!(statement["request_id"], original_id);
        let bytes = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(bytes.matches(original_id).count(), 1);
        let fixed = bytes.replace(original_id, &id);

        // Fix only the generated id and its signed reference. The second call
        // exercises the handler's reuse path and returns the recorded reply.
        let sql = match self {
            Self::Ordinary => "UPDATE secret_pending_requests SET request_id=?1, statement_bytes=?2, statement_sha256=?3 WHERE request_id=?4",
            _ => "UPDATE flow_entry_requests SET request_id=?1, statement_bytes=?2 WHERE request_id=?4",
        };
        assert_eq!(
            f.rig
                .db()
                .execute(
                    sql,
                    rusqlite::params![id, fixed.as_bytes(), digest(fixed.as_bytes()), original_id]
                )
                .unwrap(),
            1
        );
        let reply = ask();
        assert_eq!(reply["request_id"], id);
        assert_eq!(decode(&reply["statement_b64url"]), fixed.as_bytes());
        json!({"method":ASK,"params":params,"frame":"response","body":{"result":reply}})
    }
}

async fn approve(f: &Fixture, approver: Approver, requests: &[Value], conflict: bool) -> Value {
    let items: Vec<_> = requests.iter().map(|request| {
        let reply = &request["body"]["result"];
        json!({"request_id":reply["request_id"],"statement_sha256":digest(&decode(&reply["statement_b64url"]))})
    }).collect();
    let expected = if conflict {
        refusal("grant_conflict")
    } else {
        let results: Vec<_> = items
            .iter()
            .map(|item| json!({"request_id":item["request_id"],"outcome":"granted"}))
            .collect();
        json!({"result":{"results":results}})
    };
    let params = approver.sign(json!({"v":"ck-secret-use-envelope/v1","decision":"allow",
        "device_fingerprint":approver.fingerprint(),"issued_at_ms":NOW,"duration":"version",
        "grant_expires_at_ms":0,"items":items}));
    let body = f.send(APPROVE, &params, NOW, FrameType::Response).await;
    assert_eq!(body, expected, "{} approval of {items:?}", approver.name());
    json!({"method":APPROVE,"params":params,"frame":"response","body":body})
}

async fn record_case(approver: Approver, name: &str, items: &[Item]) -> Value {
    let f = approver.fixture().await;
    let requests: Vec<_> = if matches!(items, [Item::Credential, Item::OtherCredential]) {
        // The vault refuses a second request for one provider while the first is
        // pending. Hide the first from that check to model two requests recorded
        // before it existed, which approval must still refuse.
        let first = Item::Credential.request(&f);
        let shift = |by: i64| {
            let id = Item::Credential.request_id();
            let sql =
                "UPDATE flow_entry_requests SET flow_version=flow_version+?1 WHERE request_id=?2";
            assert_eq!(
                f.rig.db().execute(sql, rusqlite::params![by, id]).unwrap(),
                1
            );
        };
        shift(1);
        let second = Item::OtherCredential.request(&f);
        shift(-1);
        vec![first, second]
    } else {
        items.iter().map(|item| item.request(&f)).collect()
    };
    let approvals = if matches!(items, [Item::Credential, Item::OtherCredential]) {
        // Both keys must be pending before a grant exists, or the second
        // request is rejected before there is an approval to record.
        vec![
            approve(&f, approver, &requests[..1], false).await,
            approve(&f, approver, &requests[1..], true).await,
        ]
    } else {
        vec![approve(&f, approver, &requests, false).await]
    };
    let entry_grants = items
        .iter()
        .filter(|item| matches!(item, Item::Credential | Item::Connect))
        .count() as i64;
    assert_eq!(
        f.count("SELECT count(*) FROM flow_entry_grants"),
        entry_grants
    );

    let params = json!({});
    let mut body = if matches!(items.last(), Some(Item::Ordinary)) {
        // The ordinary grant is listed on the wire. Fix its random id in the
        // store first so the legacy projection keeps exact grant fields.
        let id = "01HF7YAT000000000000000009";
        assert_eq!(
            f.rig
                .db()
                .execute("UPDATE secret_flow_grants SET grant_id=?1", [id])
                .unwrap(),
            1
        );
        let body = f.send(LIST, &params, NOW, FrameType::Response).await;
        assert_eq!(
            body["result"]["secrets"][0]["flow_grants"][0]["grant_id"],
            id
        );
        body
    } else {
        let body = f.send(LIST, &params, NOW, FrameType::Response).await;
        assert_eq!(body, json!({"result":{"secrets":[]}}));
        body
    };
    crate::test_support::project_legacy_secret_list(&mut body["result"]);
    json!({"name":name,"approver":approver.name(),"route":approver.route(),
        "flow_requests":requests,"approvals":approvals,
        "follow_up":{"method":LIST,"params":params,"frame":"response","body":body}})
}

#[test]
fn app_approval_samples_flow_entries_v2_1_regenerate_byte_for_byte() {
    crate::test_support::run_recording(record_samples);
}

async fn record_samples() {
    use Item::{Connect, Credential, Ordinary, OtherCredential};

    let mut cases = Vec::new();
    let mut rosters = serde_json::Map::new();
    let mut registrations = serde_json::Map::new();
    for approver in [Approver::Desktop, Approver::Phone] {
        rosters.insert(approver.name().into(), approver.roster());
        registrations.insert(approver.name().into(), approver.registration());
        for (name, items) in [
            ("approve_saved_key", &[Credential][..]),
            ("approve_connect", &[Connect][..]),
            ("approve_mixed_flow", &[Credential, Connect, Ordinary][..]),
        ] {
            cases.push(record_case(approver, name, items).await);
        }
    }
    cases.push(
        record_case(
            Approver::Desktop,
            "grant_conflict",
            &[Credential, OtherCredential],
        )
        .await,
    );

    let mut bytes = serde_json::to_vec_pretty(&json!({"samples":SET,"at_ms":NOW,
        "callosum_paired_devices_read_fixtures":rosters,"phone_keys_register_params":registrations,
        "cases":cases}))
    .unwrap();
    pin_samples(SET, &mut bytes);
}
