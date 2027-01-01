use super::*;
use crate::{charge_basis::ChargeBasis, plan_detection::DetectedPlan};
use rusqlite::params;

use super::super::{gateway_create_tests::settings as gateway_fixture, taxonomy_tests::rig};

const GATEWAY_ID: &str = "apikey:anthropic-gw-acme:eu";
const CHAT_ZERO: &str = "opaque:broca-deployment:0";

fn record(kind: CredentialKind) -> VaultRecord {
    VaultRecord::new_static(
        kind,
        "source provenance",
        b"fixture-key-material".to_vec(),
        None,
    )
}

// Seed historical rows below the current writer checks, including unreadable rows.
fn put(store: &EncryptedStore, id: &str, record: &VaultRecord, state: &str, marked: bool) {
    let version = record.record_version;
    let body = Zeroizing::new(record.encode().unwrap());
    let envelope = envelope::seal(
        &store.key,
        &body,
        &RecordBinding {
            credential_id: id,
            record_version: version,
        },
    )
    .unwrap();
    sql(store, |conn| {
        conn.execute(
            "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, \
             updated_at_ms, created_at_ms, incarnation, this_computer_only) \
             VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, 'source-incarnation', ?6)",
            params![
                id,
                i64::try_from(version).unwrap(),
                store.key_id().to_hex(),
                state,
                envelope,
                marked
            ],
        )?;
        Ok(())
    });
}

fn sql<T>(store: &EncryptedStore, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> T {
    store.with_raw_conn(f).unwrap()
}

fn in_snapshot<T>(store: &EncryptedStore, f: impl FnOnce(RestoreSourceSnapshot<'_>) -> T) -> T {
    sql(store, |conn| {
        let snapshot = conn.unchecked_transaction()?;
        Ok(f(RestoreSourceSnapshot {
            conn: &snapshot,
            key: &store.key,
        }))
    })
}

fn candidate<'a>(view: &RestoreSourceSnapshot<'_>, id: &'a str) -> Box<RestoreKeyCandidate<'a>> {
    match reread_restore_key(view, id).unwrap() {
        RestoreKeyRow::Candidate(candidate) => candidate,
        RestoreKeyRow::SignIn(_) => panic!("expected a static or chat key, got a sign-in"),
        RestoreKeyRow::Decided {
            item_type,
            outcome,
            reason,
            ..
        } => {
            panic!("expected a candidate, got {item_type:?}, {outcome:?}, {reason:?}")
        }
    }
}

fn decision(
    row: RestoreKeyRow<'_>,
) -> (RestoreItemType, RestoreOutcome, RestoreReason, Option<u64>) {
    match row {
        RestoreKeyRow::Decided {
            item_type,
            outcome,
            reason,
            chat_number,
        } => (item_type, outcome, reason, chat_number),
        RestoreKeyRow::Candidate(_) | RestoreKeyRow::SignIn(_) => panic!("expected a decided row"),
    }
}

fn gateway(store: &EncryptedStore, id: &str, headers: Option<&str>, group: &str) {
    let settings = gateway_fixture();
    let encoded = serde_json::to_string(&settings.headers).unwrap();
    sql(store, |conn| {
        conn.execute(
            "INSERT INTO credential_gateway_settings VALUES \
             (?1, 'source-incarnation', ?2, ?3, ?4, ?5)",
            params![
                id,
                settings.base_url,
                settings.auth.header,
                settings.auth.scheme,
                headers.unwrap_or(&encoded)
            ],
        )?;
        conn.execute(
            "INSERT INTO credential_categories VALUES (?1, ?2)",
            params![id, group],
        )?;
        conn.execute(
            "INSERT INTO credential_provider_ids VALUES (?1, 'anthropic-gw-acme')",
            [id],
        )?;
        Ok(())
    });
}

#[test]
fn active_static_kinds_keep_record_fields_and_explicit_metadata() {
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use CredentialKind::*;

    let (root, source) = rig("restore-static", 191);
    let (_dest_root, destination) = rig("restore-static-destination", 192);
    let cases = [
        (GATEWAY_ID, ApiKey, true, Some(1)),
        ("cookie:example", Cookie, false, None),
        ("dsn:example", Dsn, false, None),
        ("opaque:example", Opaque, false, None),
        ("tokenkey:example", TokenKey, false, None),
    ];
    for (id, kind, marked, expiry) in cases {
        let mut record = record(kind);
        record.expires_at_ms = expiry;
        record.record_version = 8;
        record.resource = Some("source resource".into());
        record.issuer = Some("source MCP issuer".into());
        record.granted_scopes = Some(vec!["source-scope".into()]);
        record.identity = RecordIdentity {
            account_id: Some("not an id sync publishes".into()),
            person_id: Some("person".into()),
            org_id: Some("organization".into()),
            email: None,
            org_name: Some("Workspace".into()),
        };
        record.detected_plan = Some(DetectedPlan {
            tier: Some("plus".into()),
            raw: Some("source detection".into()),
            observed_at_ms: 21,
        });
        record.detected_plan_tier_observed_at_ms = Some(20);
        put(&source, id, &record, "active", marked);
    }
    gateway(&source, GATEWAY_ID, None, "llm-gateway");
    sql(&source, |conn| {
        conn.execute(
            "INSERT INTO sync_credential_labels VALUES (?1, 'source label')",
            [GATEWAY_ID],
        )?;
        conn.execute("INSERT INTO credential_plan_tiers (credential_id, plan_tier, observed_at_ms, since_ms) \
                      VALUES (?1, 'plus', 8, 3)", [GATEWAY_ID])?;
        conn.execute(
            "INSERT INTO credential_charge_basis \
                      (credential_id, incarnation, basis, allowance_amount, allowance_unit) \
                      VALUES (?1, 'source-incarnation', 'metered_api', '42', 'usd')",
            [GATEWAY_ID],
        )?;
        Ok(())
    });

    let recovery_key = crate::recovery::RecoveryKey::new([193; 32]);
    crate::recovery::write_wrap_file(root.path(), &recovery_key, &source.key).unwrap();
    let wrap = crate::recovery::read_wrap_file(root.path(), source.key_id()).unwrap();
    let copy = root.join("disposable");
    std::fs::create_dir(&copy).unwrap();
    drop(source);
    let path = copy.join("store.db");
    std::fs::copy(root.join("store.db"), &path).unwrap();
    let descriptor = StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };

    destination
        .with_restore_source(&descriptor, &wrap, &recovery_key, false, |view| {
            let mut visited = Vec::new();
            visit_restore_keys(&view, |position, row| {
                let RestoreKeyRow::Candidate(row) = row else {
                    panic!("unexpected source decision")
                };
                let (id, kind, mark, expiry) = cases[position as usize - 1];
                assert!(row.id == id);
                let prepared = row.prepare().unwrap();
                // The apply path can reopen the same row without retaining its plaintext.
                let reread = candidate(&view, id).prepare().unwrap();
                assert!(prepared.record.payload.expose() == reread.record.payload.expose());
                assert!(prepared.id == id);
                assert_eq!(prepared.kind.item_type(), RestoreItemType::StaticKey);
                assert_eq!(prepared.record.kind, kind);
                assert_eq!(prepared.record.record_version, 1);
                assert_eq!(prepared.record.expires_at_ms, expiry);
                assert!(prepared.record.payload.expose() == b"fixture-key-material");
                assert!(prepared.record.source == "source provenance");
                assert!(prepared.record.resource.as_deref() == Some("source resource"));
                assert!(prepared.record.issuer.is_none());
                assert!(prepared.record.granted_scopes.is_none());
                let identity = &prepared.record.identity;
                assert!(identity.account_id.as_deref() == Some("not an id sync publishes"));
                assert!(identity.person_id.as_deref() == Some("person"));
                assert!(identity.org_id.as_deref() == Some("organization"));
                assert!(identity.org_name.as_deref() == Some("Workspace"));
                let detected = prepared.record.detected_plan.unwrap();
                assert!(detected.raw.as_deref() == Some("source detection"));
                assert!(detected.tier.as_deref() == Some("plus"));
                assert_eq!(detected.observed_at_ms, 21);
                assert_eq!(prepared.record.detected_plan_tier_observed_at_ms, Some(21));
                let metadata = prepared.metadata;
                assert_eq!(metadata.this_computer_only, mark);
                if id == GATEWAY_ID {
                    assert!(metadata.groups == ["llm-gateway"]);
                    assert!(metadata.provider_ids == ["anthropic-gw-acme"]);
                    assert!(metadata.label.as_deref() == Some("source label"));
                    assert!(metadata.gateway.as_ref() == Some(&gateway_fixture()));
                    let plan = metadata.plan.unwrap();
                    assert!(plan.plan_tier == "plus");
                    assert_eq!(plan.since_ms, Some(3));
                    let payment = metadata.payment.unwrap();
                    assert_eq!(payment.basis, ChargeBasis::MeteredApi);
                    let allowance = payment.allowance.unwrap();
                    assert!(allowance.amount() == "42" && allowance.unit() == "usd");
                } else {
                    assert!(metadata.groups.is_empty());
                    assert!(metadata.provider_ids.is_empty());
                }
                visited.push(position);
                Ok::<_, RestoreItemReadError>(())
            })
            .unwrap();
            assert_eq!(visited, [1, 2, 3, 4, 5]);
        })
        .unwrap();
}

#[test]
fn chat_ids_are_canonical_and_restore_as_local_only() {
    let (_root, store) = rig("restore-chat-ids", 194);
    let mut chat = record(CredentialKind::Opaque);
    chat.expires_at_ms = Some(52);
    chat.issuer = Some("source MCP issuer".into());
    chat.granted_scopes = Some(vec!["source-scope".into()]);
    put(&store, CHAT_ZERO, &chat, "active", false);
    let last_chat = format!("{CHAT_PREFIX}{}", u64::MAX);
    put(&store, &last_chat, &chat, "active", true);
    sql(&store, |conn| {
        conn.execute(
            "INSERT INTO sync_credential_labels VALUES (?1, 'source chat label')",
            [CHAT_ZERO],
        )?;
        conn.execute(
            "INSERT INTO credential_categories VALUES (?1, 'media')",
            [CHAT_ZERO],
        )?;
        Ok(())
    });
    let invalid = ["", "01", "+1", "-1", "18446744073709551616", "abc"];
    for suffix in invalid {
        put(
            &store,
            &format!("{CHAT_PREFIX}{suffix}"),
            &chat,
            "active",
            false,
        );
    }
    put(
        &store,
        "opaque:broca-deployment:2",
        &record(CredentialKind::ApiKey),
        "active",
        false,
    );
    chat.refresh_adapter = Some("provider".into());
    put(&store, "opaque:broca-deployment:3", &chat, "active", false);

    in_snapshot(&store, |view| {
        for (id, number) in [(CHAT_ZERO, 0), (last_chat.as_str(), u64::MAX)] {
            let prepared = candidate(&view, id).prepare().unwrap();
            assert!(prepared.id == id);
            assert!(matches!(prepared.kind, RestoreKeyKind::Chat(n) if n == number));
            assert!(prepared.metadata.this_computer_only);
            assert_eq!(prepared.record.expires_at_ms, Some(52));
            assert!(prepared.record.issuer.is_none());
            assert!(prepared.record.granted_scopes.is_none());
            if number == 0 {
                assert!(prepared.metadata.groups == ["media"]);
                assert!(prepared.metadata.label.as_deref() == Some("source chat label"));
            }
        }
        for suffix in invalid.into_iter().chain(["2", "3"]) {
            let id = format!("{CHAT_PREFIX}{suffix}");
            assert_eq!(
                decision(reread_restore_key(&view, &id).unwrap()),
                (
                    RestoreItemType::OtherCredential,
                    RestoreOutcome::Skipped,
                    RestoreReason::NotPortable,
                    None,
                )
            );
        }
    });
}

#[test]
fn excluded_ids_win_over_state_and_nonportable_content_never_becomes_a_key() {
    use CredentialKind::*;

    let (_root, store) = rig("restore-key-exclusions", 195);
    let reserved = [
        "signing:ck-account-machine:1",
        "signing:fleet-record:1",
        "kem:fleet-epoch-wrap:1",
        "signing:bus-hub-account:1",
        "kem:bus-seal:1",
        crate::federation::VAULT_TRANSFER_ID,
        "signing:other",
        "kem:other",
        "github_app:agent",
        CORTEXKIT_GITHUB_RECORD_ID,
        sync_key::SYNC_KEY_RECORD_ID,
    ];
    for id in reserved {
        put(&store, id, &record(ApiKey), "corrupt", false);
    }
    // An older writer may have left an unmarked row. It is otherwise a portable static key.
    let own = RelaySource::Github.own_id();
    put(&store, own, &record(Opaque), "active", false);
    let mut ssh = record(ApiKey);
    ssh.agent_ssh = Some(crate::record::AgentSsh {
        targets: vec![crate::record::AgentSshTarget {
            user: None,
            host: "localhost".into(),
            port: None,
        }],
    });
    put(&store, "apikey:ssh", &ssh, "active", false);
    let mut refreshing = record(ApiKey);
    refreshing.refresh_adapter = Some("provider".into());
    put(&store, "apikey:refreshing", &refreshing, "active", false);
    let mut login = record(ApiKey);
    login.kind = Oauth;
    put(&store, "oauth:legacy", &login, "active", false);
    login.oauth = Some(crate::oauth::OAuthCredential {
        access_token: "source access".to_owned().into(),
        refresh_token: "source refresh".to_owned().into(),
        expires_at_ms: None,
        token_url: String::new(),
        client_id: None,
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    });
    login.refresh_adapter = Some("provider".into());
    put(&store, "oauth:login", &login, "active", false);
    sql(&store, |conn| {
        conn.execute(
            "UPDATE credentials SET incarnation = lower(hex(randomblob(16))) WHERE credential_id = ?1",
            ["oauth:login"],
        )
    });
    put(&store, "github_app:installed", &login, "active", false);
    put(
        &store,
        "opaque:wrong-kind",
        &record(SigningKey),
        "active",
        false,
    );

    in_snapshot(&store, |view| {
        for id in reserved.into_iter().chain([
            own,
            "apikey:ssh",
            "apikey:refreshing",
            "oauth:legacy",
            "github_app:installed",
            "opaque:wrong-kind",
        ]) {
            assert_eq!(
                decision(reread_restore_key(&view, id).unwrap()),
                (
                    RestoreItemType::OtherCredential,
                    RestoreOutcome::Skipped,
                    RestoreReason::NotPortable,
                    None,
                )
            );
        }
        let RestoreKeyRow::SignIn(login) = reread_restore_key(&view, "oauth:login").unwrap() else {
            panic!("expected a sign-in, not a portable key");
        };
        assert!(matches!(login.prepare(1), Err(RestoreReason::SignInAgain)));
    });
}

#[test]
fn state_and_damage_are_counted_in_source_order_without_guessing_kind() {
    let (_root, store) = rig("restore-key-row-order", 196);
    let mut login = record(CredentialKind::Opaque);
    login.kind = CredentialKind::Oauth;
    for (id, state, value) in [
        ("opaque:zzz", "active", record(CredentialKind::Opaque)),
        (
            "opaque:broca-deployment:1",
            "retired",
            record(CredentialKind::Opaque),
        ),
        (
            "opaque:broca-deployment:0",
            "corrupt",
            record(CredentialKind::Opaque),
        ),
        ("oauth:retired", "retired", login.clone()),
        ("oauth:corrupt", "corrupt", login),
        ("apikey:retired", "retired", record(CredentialKind::ApiKey)),
        ("apikey:corrupt", "corrupt", record(CredentialKind::ApiKey)),
        (
            "apikey:broken-envelope",
            "active",
            record(CredentialKind::ApiKey),
        ),
    ] {
        put(&store, id, &value, state, false);
    }
    sql(&store, |conn| {
        conn.execute("UPDATE credentials SET envelope = X'00' WHERE credential_id = 'apikey:broken-envelope'", [])?;
        Ok(())
    });
    use RestoreItemType::{ChatKey, OtherCredential};
    use RestoreOutcome::{Damaged, Skipped};
    use RestoreReason::{NotActive, Unreadable};
    let expected = [
        (OtherCredential, Damaged, Unreadable, None),
        (OtherCredential, Damaged, Unreadable, None),
        (OtherCredential, Skipped, NotActive, None),
        (OtherCredential, Damaged, Unreadable, None),
        (OtherCredential, Skipped, NotActive, None),
        (ChatKey, Damaged, Unreadable, Some(0)),
        (ChatKey, Skipped, NotActive, Some(1)),
    ];
    in_snapshot(&store, |view| {
        let mut decisions = Vec::new();
        visit_restore_keys(&view, |position, row| {
            if position == 8 {
                let RestoreKeyRow::Candidate(row) = row else {
                    panic!("expected intact row")
                };
                assert!(row.prepare().is_ok());
            } else {
                decisions.push(decision(row));
            }
            Ok::<_, RestoreItemReadError>(())
        })
        .unwrap();
        assert_eq!(decisions, expected);
    });
    assert_eq!(
        sql(&store, |conn| conn.query_row(
            "SELECT state FROM credentials WHERE credential_id = 'apikey:broken-envelope'",
            [],
            |row| row.get::<_, String>(0),
        )),
        "active"
    );
}

#[test]
fn preparation_refuses_current_writer_violations_without_discarding_other_rows() {
    use CredentialKind::*;

    let (_root, store) = rig("restore-key-prepare", 197);
    let mut bedrock = record(ApiKey);
    bedrock.payload =
        b"bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29tLz9BY3Rpb249Q2FsbFdpdGhCZWFyZXJUb2tlbg=="
            .to_vec()
            .into();
    put(
        &store,
        "apikey:bedrock-short-term",
        &bedrock,
        "active",
        false,
    );
    bedrock.kind = Opaque;
    put(&store, CHAT_ZERO, &bedrock, "active", false);
    put(
        &store,
        "apikey:token-mismatch",
        &record(TokenKey),
        "active",
        false,
    );
    put(
        &store,
        "tokenkey:kind-mismatch",
        &record(ApiKey),
        "active",
        false,
    );
    put(
        &store,
        "apikey:bad-provider",
        &record(ApiKey),
        "active",
        false,
    );
    sql(&store, |conn| {
        conn.execute(
            "INSERT INTO credential_provider_ids VALUES ('apikey:bad-provider', 'NOT-VALID')",
            [],
        )?;
        Ok(())
    });
    put(&store, GATEWAY_ID, &record(ApiKey), "active", false);
    gateway(&store, GATEWAY_ID, None, "media");
    let mut cookie = record(Cookie);
    cookie.expires_at_ms = Some(1);
    put(&store, "cookie:with-expiry", &cookie, "active", false);
    put(&store, "cookie:valid", &record(Cookie), "active", false);
    let mut expired = record(ApiKey);
    expired.expires_at_ms = Some(1);
    put(&store, "apikey:expired", &expired, "active", false);

    in_snapshot(&store, |view| {
        for id in [
            "apikey:bedrock-short-term",
            CHAT_ZERO,
            "apikey:token-mismatch",
            "tokenkey:kind-mismatch",
            "apikey:bad-provider",
            GATEWAY_ID,
            "cookie:with-expiry",
        ] {
            assert_eq!(
                candidate(&view, id).prepare().err(),
                Some(RestoreReason::NotAcceptedHere)
            );
        }
        assert!(candidate(&view, "cookie:valid").prepare().is_ok());
        let expired = candidate(&view, "apikey:expired").prepare().unwrap();
        assert_eq!(expired.record.expires_at_ms, Some(1));
    });
    let err = store
        .create("tokenkey:generic-deposit", &record(TokenKey))
        .unwrap_err();
    assert!(matches!(err, StoreOpError::TokenKeyWriteReserved));
}

#[test]
fn malformed_gateway_is_damage_but_a_failed_gateway_read_stops_the_visitor() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let (_root, store) = rig("restore-key-gateway-damage", 198);
    let shared = "apikey:anthropic-gw-acme:a";
    let local = "apikey:anthropic-gw-acme:b";
    for (id, marked) in [(shared, false), (local, true)] {
        put(
            &store,
            id,
            &record(CredentialKind::ApiKey),
            "active",
            marked,
        );
        gateway(&store, id, Some("not gateway JSON"), "llm-gateway");
    }
    put(
        &store,
        "apikey:zz-last",
        &record(CredentialKind::ApiKey),
        "active",
        false,
    );
    in_snapshot(&store, |view| {
        let mut positions = Vec::new();
        visit_restore_keys(&view, |position, row| {
            positions.push(position);
            if position == 3 {
                let RestoreKeyRow::Candidate(row) = row else {
                    panic!("expected intact row")
                };
                assert!(row.prepare().is_ok());
            } else {
                assert_eq!(
                    decision(row),
                    (
                        RestoreItemType::OtherCredential,
                        RestoreOutcome::Damaged,
                        RestoreReason::Unreadable,
                        None
                    )
                );
            }
            Ok::<_, RestoreItemReadError>(())
        })
        .unwrap();
        assert_eq!(positions, [1, 2, 3]);
    });
    store
        .with_raw_writer_mut(|conn| {
            conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Read {
                    table_name: "credential_gateway_settings",
                    column_name: "headers_json",
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }))
        })
        .unwrap();
    in_snapshot(&store, |view| {
        let mut called = false;
        let failed = visit_restore_keys(&view, |_, _| {
            called = true;
            Ok(())
        });
        assert_eq!(failed, Err(RestoreItemReadError::Storage));
        assert!(!called);
    });
    store.clear_writer_authorizer().unwrap();
}

#[test]
fn taken_names_win_before_preparation_and_only_chat_keys_compare_payloads() {
    let (_source_root, source) = rig("restore-key-taken-source", 199);
    let (_dest_root, destination) = rig("restore-key-taken-dest", 200);
    let same = record(CredentialKind::Opaque);
    let mut different = record(CredentialKind::Opaque);
    different.payload = b"other-key-material".to_vec().into();
    let wrong_kind = record(CredentialKind::ApiKey);
    let mut refreshing = same.clone();
    refreshing.refresh_adapter = Some("provider".into());
    for (id, kept, state) in [
        (CHAT_ZERO, &same, "active"),
        ("opaque:broca-deployment:1", &different, "active"),
        ("opaque:broca-deployment:2", &wrong_kind, "active"),
        ("opaque:broca-deployment:3", &refreshing, "active"),
        ("opaque:broca-deployment:4", &same, "retired"),
        ("opaque:broca-deployment:5", &same, "active"),
    ] {
        put(&source, id, &same, "active", false);
        put(&destination, id, kept, state, true);
    }
    put(&source, "opaque:broca-deployment:6", &same, "active", false);
    put(
        &source,
        "apikey:token-mismatch",
        &record(CredentialKind::TokenKey),
        "active",
        false,
    );
    sql(&destination, |conn| {
        conn.execute(
            "INSERT INTO sync_credential_labels VALUES (?1, 'other chat label')",
            [CHAT_ZERO],
        )?;
        conn.execute("UPDATE credentials SET envelope = X'00' WHERE credential_id = 'opaque:broca-deployment:5'", [])?;
        Ok(())
    });

    in_snapshot(&source, |view| {
        sql(&destination, |conn| {
            for n in 0..=6 {
                let id = format!("{CHAT_PREFIX}{n}");
                let expected = if n == 0 {
                    RestoreOutcome::AlreadyHere
                } else {
                    RestoreOutcome::ChatKeyConflict
                };
                assert_eq!(
                    candidate(&view, &id).taken_outcome(conn, &destination.key),
                    Ok(expected)
                );
            }
            let static_key = candidate(&view, "apikey:token-mismatch");
            // The name check can come from sync or a remote record, not just a local row.
            assert_eq!(
                static_key.taken_outcome(conn, &destination.key),
                Ok(RestoreOutcome::AlreadyHere)
            );
            assert_eq!(
                static_key.prepare().err(),
                Some(RestoreReason::NotAcceptedHere)
            );
            assert_eq!(conn.query_row(
            "SELECT state FROM credentials WHERE credential_id = 'opaque:broca-deployment:5'", [],
            |row| row.get::<_, String>(0),
        )?, "active");
            Ok(())
        })
    });
}
