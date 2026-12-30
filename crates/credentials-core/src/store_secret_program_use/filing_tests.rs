use super::{tests, *};
use crate::{
    agent_secret::{ApprovalEnvelope, ApprovalItem, MAX_SECRET_PENDING_PER_SCOPE},
    audit::{AuditCtx, AuditOp},
    fleet_record_guard::{FleetKeyBook, FleetRecordGuard, KeyBookSnapshot},
    program_place_reading::ProgramFileIdentity,
    store::{
        secret_program_places::SecretProgramFile,
        store_agent_secrets::fleet_agent_cards::observe_feed_record, taxonomy_tests::rig,
        MasterKey, PhoneOperation,
    },
    test_support::TestTempDir,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};

const NOW: i64 = 1_700_000_000_000;
const MACHINE: &str = "11111111111111111111111111111111";
const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
const AGENT: &str = "cedar";
const KEY_SEED: u8 = 95;

struct Setup {
    root: TestTempDir,
    store: EncryptedStore,
    scope: AskingScope,
    key: ProgramInputKey,
    target: ProgramInputTarget,
    inspection: ProgramInputInspection,
}

impl Setup {
    fn new(label: &str, fleet: bool) -> Self {
        let (root, store) = rig(label, KEY_SEED);
        store
            .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
            .unwrap();
        set_local_programs(&store, true);
        if fleet {
            store.fenced_write(|tx| tx.execute_batch(
                "UPDATE secret_permission_state SET mode='fleet';
                 INSERT INTO settings (name,value,updated_at_ms) VALUES ('fleet.current','0000000000000000000000000000000f',0);",
            )).unwrap();
            store
                .fleet_records_caught_up("0000000000000000000000000000000f", 0)
                .unwrap();
        }
        let incarnation = tests::save_program_key(&store);
        let scope = tests::scope();
        let target = tests::target();
        let place = store
            .add_secret_program_place(
                SecretProgramPlaceOwner {
                    name: "key",
                    incarnation,
                    machine_id: Some(MACHINE),
                },
                &target.written,
                &file(&target),
                NOW,
            )
            .unwrap()
            .place;
        let (start, key) = store
            .preflight_program_start("key", Some(MACHINE), &scope, &target, NOW)
            .unwrap();
        assert_eq!(start, ProgramStart::Unknown);
        let inspection = ProgramInputInspection {
            place: ProgramInputPlace {
                place_id: place.place_id,
                confirmation_id: place.confirmation_id,
            },
            written: target.written.clone(),
            observation: ProgramReading {
                file: Some(target.program.clone()),
                identity: Some(ProgramFileIdentity {
                    device: 1,
                    inode: 2,
                    size: file(&target).size,
                    ctime: 3,
                    ctime_nsec: 0,
                }),
                sha256: Some(target.sha256.clone()),
                rule_version: secret_rules::program_place::RULE_VERSION,
                refusal: None,
            },
            release_read: false,
        };
        Self {
            root,
            store,
            scope,
            key,
            target,
            inspection,
        }
    }

    fn file_call(
        &self,
        expected_request: Option<&str>,
    ) -> Result<ProgramInputFilingOutcome, SecretError> {
        self.store.file_program_input(
            &ProgramInputFiling {
                scope: &self.scope,
                agent_id: AGENT,
                key: &self.key,
                target: &self.target,
                inspection: &self.inspection,
                expected_request,
                ready_to_file: true,
            },
            || {
                if expected_request.is_some() {
                    NOW + 3
                } else {
                    NOW + 1
                }
            },
        )
    }

    fn file_fleet(&self) -> String {
        let ProgramInputFilingOutcome::FleetCard(card) = self.file_call(None).unwrap() else {
            panic!("the first call should file a fleet card");
        };
        card.request_id
    }

    fn file_forwarded(&self) -> String {
        let ProgramInputFilingOutcome::Reply(reply) = self.file_call(None).unwrap() else {
            panic!("the first call should file a forwarded card");
        };
        reply["request_id"]
            .as_str()
            .expect("filed request id")
            .into()
    }

    fn statement(&self, id: &str) -> Vec<u8> {
        self.store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT statement_bytes FROM secret_filed_requests WHERE request_id=?1",
                    [id],
                    |r| r.get(0),
                )
            })
            .unwrap()
    }

    fn approval_live(&self, id: &str, statement: &Value, now: i64) -> bool {
        self.store
            .with_raw_conn(|conn| {
                self.store
                    .program_input_approval_live(conn, id, statement, now)
            })
            .unwrap()
    }

    fn approve_forwarded(&self, id: &str, duration: &str, lifetime_ms: u64) -> Value {
        const FINGERPRINT: &str = "44444444444444444444444444444444";
        let signer = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let phone = |op: &PhoneOperation| {
            self.store
                .secret_phone_operation(
                    FINGERPRINT,
                    Some("pair-A"),
                    NOW + 2,
                    op,
                    || true,
                    || NOW + 2,
                )
                .unwrap()
        };
        phone(&PhoneOperation::Register {
            deposit_pub: vec![2; 32],
            approval_pub: signer
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        });
        let envelope = self.envelope(id, duration, lifetime_ms, FINGERPRINT);
        let signature: Signature = signer.sign(&envelope);
        phone(&PhoneOperation::Approve {
            envelope,
            signature: signature.to_der().as_bytes().to_vec(),
            digests: None,
            card_ref: Some("card-1".into()),
        })
    }

    fn envelope(&self, id: &str, duration: &str, lifetime_ms: u64, fingerprint: &str) -> Vec<u8> {
        let issued_at_ms = (NOW + 2) as u64;
        ApprovalEnvelope {
            v: "ck-secret-use-envelope/v1".into(),
            items: vec![ApprovalItem {
                request_id: id.into(),
                statement_sha256: crate::store::sha256_hex_of_bytes(&self.statement(id)),
            }],
            decision: "allow".into(),
            duration: duration.into(),
            grant_expires_at_ms: issued_at_ms + lifetime_ms,
            device_fingerprint: fingerprint.into(),
            issued_at_ms,
        }
        .canonical_bytes()
        .unwrap()
    }

    fn file_to_approvals(&self, id: &str) {
        self.claim_filing(id);
        self.store
            .record_agent_card_filing(id, Some("card-1"), false, false)
            .unwrap();
    }

    fn claim_filing(&self, id: &str) {
        self.store
            .claim_agent_card_filing(id, NOW + 2, false, false)
            .unwrap()
            .expect("send the program card");
    }

    fn read_fleet_yes(&self, id: &str) -> FleetKeyBook {
        self.read_fleet_yes_with_reply(id, true)
    }

    fn read_fleet_yes_with_reply(&self, id: &str, filing_reply_arrived: bool) -> FleetKeyBook {
        use fleet_records::{DeviceObservation, DeviceSnapshot};

        let signer = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let public = signer.verifying_key().to_encoded_point(false);
        let fingerprint = cortexkit_fleet_records::fingerprint(public.as_bytes());
        let keys = KeyBookSnapshot {
            devices: DeviceSnapshot {
                devices: vec![DeviceObservation {
                    device_fingerprint: "44444444444444444444444444444444".into(),
                    pairing_id: "pair-A".into(),
                    approval_key_fingerprint: fingerprint.clone(),
                    approval_public_key: Some(public.as_bytes().to_vec()),
                    fleet_records: true,
                    fleet_since_ms: 1,
                }],
                own_apps: Vec::new(),
                self_app: None,
                removed_from_account: false,
                left_out: Default::default(),
            },
            paired_boxes: Default::default(),
            peer_versions: vec![],
            observed_at_ms: (NOW + 1) as u64,
        }
        .reconcile(&self.store, &FleetRecordGuard::new(MACHINE.into()))
        .unwrap();
        if filing_reply_arrived {
            self.file_to_approvals(id);
        } else {
            self.claim_filing(id);
        }
        let envelope = self.envelope(id, "once", 600_000, &fingerprint);
        let signature: Signature = signer.sign(&envelope);
        let statement = URL_SAFE_NO_PAD.encode(self.statement(id));
        self.store.fenced_write(|tx| observe_feed_record(tx, &json!({
            "elicitation_id":"card-1", "kind":"secret_use", "state":"answered",
            "answered_choice_id":"allow",
            "secret_use":{"items":[{"statement_b64url":statement}]},
            "secret_use_envelope_b64url":URL_SAFE_NO_PAD.encode(envelope),
            "secret_use_signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        }), NOW + 2)).unwrap();
        assert!(
            self.store.fleet_card_answers_unverified(NOW + 2).unwrap(),
            "the feed must have queued the signed yes for verification"
        );
        keys
    }

    fn remove_computer(&self) {
        self.store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO settings (name,value,updated_at_ms) VALUES (?1,'true',?2)",
                    params![fleet_records::REMOVED_FROM_ACCOUNT_SETTING, NOW + 2],
                )
            })
            .unwrap();
    }

    fn is_approved(&self, id: &str) -> bool {
        self.store
            .program_input_open_inspection(id, &self.target)
            .unwrap()
            .is_some_and(|open| open.approved)
    }
}

fn file(target: &ProgramInputTarget) -> SecretProgramFile {
    SecretProgramFile {
        file: target.program.clone(),
        size: 23,
        sha256: target.sha256.clone(),
    }
}

fn set_local_programs(store: &EncryptedStore, enabled: bool) {
    store
        .set_secret_local_programs_audited(
            enabled,
            AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
        )
        .unwrap();
}

#[test]
fn turning_off_local_programs_invalidates_a_card_already_on_the_phone() {
    let setup = Setup::new("program-switch-off", true);
    let id = setup.file_fleet();
    let keys = setup.read_fleet_yes(&id);
    set_local_programs(&setup.store, false);
    setup
        .store
        .settle_fleet_card_answers_with_clock(&keys, NOW + 2, || NOW + 3)
        .unwrap();

    assert!(
        !setup.is_approved(&id),
        "a yes from the already-filed card cannot take effect after the switch is off"
    );
}

#[test]
fn a_card_for_another_incarnation_cannot_approve_the_key_now_saved_under_that_name() {
    let setup = Setup::new("program-card-incarnation", true);
    let id = setup.file_fleet();
    let mut statement: Value = serde_json::from_slice(&setup.statement(&id)).unwrap();
    assert!(setup.approval_live(&id, &statement, NOW + 2));
    statement["secret"]["incarnation"] = json!("0".repeat(32));
    assert!(
        !setup.approval_live(&id, &statement, NOW + 2),
        "the reviewed key incarnation must match the key that would be released"
    );
}

#[test]
fn a_card_at_its_deadline_cannot_approve_a_program_start() {
    let setup = Setup::new("program-card-expiry", true);
    let id = setup.file_fleet();
    let statement: Value = serde_json::from_slice(&setup.statement(&id)).unwrap();
    let deadline = statement["request_expires_at_ms"].as_i64().unwrap();
    assert!(setup.approval_live(&id, &statement, deadline - 1));
    let keys = setup.read_fleet_yes(&id);
    setup
        .store
        .settle_fleet_card_answers_with_clock(&keys, NOW + 2, || deadline)
        .unwrap();
    assert!(
        !setup.is_approved(&id),
        "a yes read in time must not take effect if the card expires while it waits for settlement"
    );
}

#[test]
fn the_card_must_name_both_the_confirmed_file_and_its_bytes() {
    let setup = Setup::new("program-card-confirmed-file", true);
    let id = setup.file_fleet();
    let statement: Value = serde_json::from_slice(&setup.statement(&id)).unwrap();
    assert!(setup.approval_live(&id, &statement, NOW + 2));
    for (field, different, meaning) in [
        ("file", json!("/opt/tools/another"), "file"),
        ("sha256", json!("b".repeat(64)), "hash"),
    ] {
        let mut other = statement.clone();
        other["run"][field] = different;
        assert!(
            !setup.approval_live(&id, &other, NOW + 2),
            "a card for a different {meaning} cannot approve the confirmed program"
        );
    }
}

#[test]
fn a_forwarded_program_card_refuses_an_hour_but_can_still_be_approved_once() {
    let setup = Setup::new("program-forwarded-duration", false);
    let id = setup.file_forwarded();
    assert_eq!(
        setup.approve_forwarded(&id, "hour", 3_600_000),
        json!({"results":[{"request_id":id,"outcome":"refused","code":"approval_invalid"}]}),
        "the phone cannot turn approval for one run into an hour of access"
    );
    assert_eq!(
        setup.approve_forwarded(&id, "once", 600_000)["results"][0]["outcome"],
        "granted",
        "the same card still accepts the duration it offered"
    );
}

#[test]
fn the_phone_cannot_approve_a_program_card_filed_for_a_different_mode() {
    let setup = Setup::new("program-card-filing-mode", false);
    let id = setup.file_forwarded();
    let statement = serde_json::from_slice(&setup.statement(&id)).unwrap();
    assert!(setup.approval_live(&id, &statement, NOW + 2));

    // Keep the phone's signed statement intact while making the filing record
    // disagree about the mode that owns the request.
    assert_eq!(
        setup
            .store
            .fenced_write(|tx| tx.execute(
                "UPDATE secret_filed_requests SET mode='fleet' WHERE request_id=?1",
                [&id],
            ))
            .unwrap(),
        1
    );
    assert_eq!(
        setup.approve_forwarded(&id, "once", 600_000),
        json!({"results":[{"request_id":id,"outcome":"refused","code":"approval_invalid"}]})
    );
    assert!(!setup.is_approved(&id));
}

#[test]
fn a_caller_cannot_open_more_program_cards_than_its_scope_can_hold() {
    for fleet in [false, true] {
        let mut setup = Setup::new(&format!("program-cards-full-{fleet}"), fleet);
        for i in 0..MAX_SECRET_PENDING_PER_SCOPE {
            setup.target.start_id = format!("{i:032x}");
            if fleet {
                setup.file_fleet();
            } else {
                setup.file_forwarded();
            }
        }
        setup.target.start_id = format!("{:032x}", MAX_SECRET_PENDING_PER_SCOPE);
        assert!(
            matches!(setup.file_call(None), Err(SecretError::PendingLimit)),
            "the next start must not open another card in the same scope (fleet={fleet})"
        );
    }
}

#[test]
fn declining_one_run_does_not_refuse_the_agents_waiting_website_permission() {
    let setup = Setup::new("program-decline-does-not-refuse-website", true);
    let id = setup.file_fleet();
    setup.file_to_approvals(&id);

    setup.store.fenced_write(|tx| {
        // The website permission survived on the list of permissions to keep after a fleet join.
        tx.execute_batch(
            "INSERT INTO fleet_accepted_grants
                 (grant_id,record_digest,issuer,fleet_id,computers,issued_at_ms,deliver_until_ms,replaces,accepted_at_ms)
             VALUES ('web-grant','digest','approver','former-fleet','[]',0,1,'[]',0);
             INSERT INTO fleet_join_keep (grant_id,row_key,fleet_id,kind,actions)
             VALUES ('web-grant','web-row','former-fleet','secret','[]');",
        )?;
        tx.execute(
            "INSERT INTO fleet_grant_rows (grant_id,row_key,holder,subject,resource,actions)
             VALUES ('web-grant','web-row',?1,'{\"kind\":\"secret\",\"id\":\"key\"}','{}','[]')",
            [json!({"kind":"agent","agent_id":AGENT}).to_string()],
        )?;
        observe_feed_record(tx, &json!({
            "elicitation_id":"card-1", "kind":"secret_use", "state":"answered",
            "answered_choice_id":"decline",
        }), NOW + 2)?;

        assert!(
            !tx.query_row("SELECT refused FROM fleet_join_keep WHERE grant_id='web-grant'", [], |row| row.get::<_, bool>(0))?,
            "saying no to one run must not take away the Fonso's chance to keep its website permission"
        );
        Ok(())
    }).unwrap();
    assert!(
        setup
            .store
            .program_input_open_inspection(&id, &setup.target)
            .unwrap()
            .is_none(),
        "the program start itself must have closed"
    );
}

#[test]
fn changing_only_the_website_destination_keeps_the_program_card_open() {
    let setup = Setup::new("program-card-website-edit", true);
    let id = setup.file_fleet();
    assert_eq!(
        setup
            .store
            .agent_card_filing_candidates(NOW + 2)
            .unwrap()
            .as_slice(),
        std::slice::from_ref(&id)
    );

    // Keep the key's value and incarnation while changing where it may go on the web.
    setup
        .store
        .fenced_write(|tx| {
            let (_, value) = setup
                .store
                .program_input_material(tx, "key")?
                .expect("saved key");
            setup.store.write_edited_secret_row(
                tx,
                "key",
                &setup.key.incarnation,
                &agent_secret::SecretScope::ApiKey {
                    host: "example.test".into(),
                    path_prefix: None,
                    location: "authorization_bearer".into(),
                },
                &SecretMaterial::ApiKey(value),
            )
        })
        .unwrap();

    assert_eq!(
        setup
            .store
            .agent_card_filing_candidates(NOW + 2)
            .unwrap()
            .as_slice(),
        std::slice::from_ref(&id),
        "changing the website must not withdraw the person's existing request to run the program"
    );
}

#[test]
fn a_removed_computer_cannot_find_the_key_to_open_a_program_card() {
    let setup = Setup::new("program-preflight-computer-removed", true);
    setup.remove_computer();
    assert_eq!(
        setup
            .store
            .preflight_program_start("key", Some(MACHINE), &setup.scope, &setup.target, NOW + 3)
            .err(),
        Some(SecretError::NotFound),
        "a removed computer must not even learn that the program key is present"
    );
}

#[test]
fn a_yes_that_arrives_after_a_repeat_read_requires_a_fresh_read_before_release() {
    let mut setup = Setup::new("program-release-fresh-read", false);
    let id = setup.file_forwarded();
    let open = setup
        .store
        .program_input_open_inspection(&id, &setup.target)
        .unwrap()
        .unwrap();
    assert!(!open.approved);
    setup.inspection = open.inspection;
    assert_eq!(
        setup.approve_forwarded(&id, "once", 600_000)["results"][0]["outcome"],
        "granted"
    );
    assert!(
        matches!(
            setup.file_call(Some(&id)).unwrap(),
            ProgramInputFilingOutcome::Retry
        ),
        "the repeat used a saved file identity: the racing yes must not unlock an uninspected file"
    );
    assert!(
        setup.is_approved(&id),
        "the caller can still spend the yes after rereading the file"
    );
    setup.inspection.release_read = true;
    assert!(matches!(
        setup.file_call(Some(&id)).unwrap(),
        ProgramInputFilingOutcome::Released(_)
    ));
}

#[test]
fn a_computer_removed_between_approval_and_release_cannot_spend_the_yes() {
    let mut setup = Setup::new("program-release-computer-removed", true);
    let id = setup.file_fleet();
    let keys = setup.read_fleet_yes(&id);
    setup
        .store
        .settle_fleet_card_answers_with_clock(&keys, NOW + 2, || NOW + 2)
        .unwrap();
    assert!(setup.is_approved(&id));
    setup.inspection.release_read = true;
    setup.remove_computer();
    assert!(
        matches!(
            setup.file_call(Some(&id)).unwrap(),
            ProgramInputFilingOutcome::Retry
        ),
        "an otherwise releasable key must stay in the vault after the computer was removed"
    );
}

#[test]
fn releasing_a_key_leaves_the_answered_program_card_in_approvals() {
    let mut setup = Setup::new("program-release-keeps-card", true);
    let id = setup.file_fleet();
    let keys = setup.read_fleet_yes(&id);
    setup
        .store
        .settle_fleet_card_answers_with_clock(&keys, NOW + 2, || NOW + 2)
        .unwrap();
    assert!(setup.is_approved(&id));

    setup.inspection.release_read = true;
    assert!(matches!(
        setup.file_call(Some(&id)).unwrap(),
        ProgramInputFilingOutcome::Released(_)
    ));
    assert_eq!(
        setup.store.agent_card_withdrawals(NOW + 3).unwrap(),
        Vec::<String>::new(),
        "using the key must not ask Approvals to withdraw the answered card"
    );
}

#[test]
fn cancelling_an_approved_start_withdraws_the_card_discovered_in_the_feed() {
    let setup = Setup::new("program-cancel-withdraws-card", true);
    let id = setup.file_fleet();
    // Approvals has the card, but the vault only learns its ID from the answer.
    let keys = setup.read_fleet_yes_with_reply(&id, false);
    setup
        .store
        .settle_fleet_card_answers_with_clock(&keys, NOW + 2, || NOW + 2)
        .unwrap();
    assert!(setup.is_approved(&id));
    assert!(setup
        .store
        .agent_card_withdrawals(NOW + 2)
        .unwrap()
        .is_empty());

    assert!(setup
        .store
        .cancel_program_start(&setup.scope, &setup.target.start_id, false, NOW + 3)
        .unwrap());
    assert_eq!(
        setup.store.agent_card_withdrawals(NOW + 3).unwrap(),
        ["card-1"],
        "cancelling the start must withdraw the answered card even without a filing reply"
    );
}

#[test]
fn opening_a_saved_copy_does_not_restore_a_yes_the_program_already_spent() {
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

    let mut setup = Setup::new("program-yes-restore", false);
    let id = setup.file_forwarded();
    assert_eq!(
        setup.approve_forwarded(&id, "once", 600_000)["results"][0]["outcome"],
        "granted"
    );
    assert!(setup.is_approved(&id));
    let make_copy = |name| {
        let path = setup.root.join(name).to_str().unwrap().to_owned();
        setup
            .store
            .with_raw_conn(|conn| conn.execute("VACUUM INTO ?1", [&path]))
            .unwrap();
        StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite { path },
        }
    };
    let copies = [
        (false, make_copy("writer.db")),
        (true, make_copy("recovery.db")),
    ];

    setup.inspection.release_read = true;
    assert!(matches!(
        setup.file_call(Some(&id)).unwrap(),
        ProgramInputFilingOutcome::Released(_)
    ));
    drop(setup.store);

    for (recovery, copy) in copies {
        let sqlite = crate::test_support::open_ready_sqlite(&copy).unwrap();
        let key = MasterKey::from_bytes([KEY_SEED; 32]);
        let restored = if recovery {
            EncryptedStore::open_for_recovery(sqlite, key)
        } else {
            EncryptedStore::open(sqlite, key)
        }
        .unwrap();
        assert!(
            restored.program_input_open_inspection(&id, &setup.target).unwrap().is_none(),
            "opening the older copy must not let the caller use the same yes again (recovery={recovery})"
        );
    }
}
