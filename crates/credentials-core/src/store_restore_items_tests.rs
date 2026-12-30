use super::{module_items::*, saved_secrets::*, *};
use crate::{
    agent_secret::{
        self, LocalProgram, LocalProgramTarget, LocalProgramUse, SecretMaterial, SecretRule,
        SecretScope,
    },
    federation::SELF_MEMBER_SETTING,
    recovery::restore_context::{
        RestoreDocumentDigest, RestoreMachineId, RestoreModulePrefixes, RestorePlanDigest,
        RestoreRunContext, RestoreRunId,
    },
    secret::Secret,
    store::{
        local_programs::{self, OWN_COMPUTER},
        restore_source::RestoreSourceSnapshot,
        store_agent_secrets::{
            phone::{columns, BASIC_AUTH_SETTING, LOCAL_PROGRAMS_SETTING, MULTI_HOST_SETTING},
            SecretHomeRole, SECRET_HOME_SELF, SECRET_HOME_SETTING,
        },
        sync::restore_names::RestoreNames,
        taxonomy_tests::rig,
        EncryptedStore,
    },
};
use rusqlite::{params, Connection};

fn sql<T>(store: &EncryptedStore, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> T {
    store.with_raw_conn(f).unwrap()
}

fn snapshot<T>(store: &EncryptedStore, f: impl FnOnce(&RestoreSourceSnapshot<'_>) -> T) -> T {
    sql(store, |conn| {
        let tx = conn.unchecked_transaction()?;
        Ok(f(&RestoreSourceSnapshot {
            conn: &tx,
            key: &store.key,
        }))
    })
}

fn setting(store: &EncryptedStore, name: &str, value: impl rusqlite::ToSql) {
    sql(store, |conn| {
        conn.execute(
            "INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 1)",
            params![name, value],
        )?;
        Ok(())
    });
}

fn key_scope(location: &str) -> SecretScope {
    SecretScope::ApiKey {
        host: "restore.example".to_owned(),
        path_prefix: Some("/api".to_owned()),
        location: location.to_owned(),
    }
}

fn multi_host() -> SecretScope {
    SecretScope::ApiKeyRules {
        rules: ["other.example", "restore.example"]
            .map(|host| SecretRule {
                host: host.to_owned(),
                path_prefix: Some("/api".to_owned()),
                port: None,
            })
            .into(),
        location: "authorization_bearer".to_owned(),
    }
}

fn origin(host: &str) -> String {
    format!("https://{host}")
}

fn api_material() -> SecretMaterial {
    SecretMaterial::ApiKey(Secret::new(b"fixture-key-material".to_vec()))
}

fn site_material() -> SecretMaterial {
    SecretMaterial::SiteLogin {
        username: Secret::new("fixture-user".to_owned()),
        password: Secret::new("fixture-password".to_owned()),
        otpauth: None,
    }
}

// Seed historical rows without going through today's destination gates.
fn put_secret(
    store: &EncryptedStore,
    name: &str,
    scope: &SecretScope,
    material: &SecretMaterial,
    marked: bool,
) {
    sql(store, |conn| {
        let incarnation: String =
            conn.query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?;
        let sealed = agent_secret::seal(&store.key, &incarnation, name, scope, material).unwrap();
        let scope_json = scope.scope_json().unwrap();
        let (host, prefix, location, origin) = columns(scope);
        conn.execute(
            "INSERT INTO agent_secrets (name, kind, incarnation, state, host, path_prefix, location, origin, \
             record_version, key_id, envelope, created_at_ms, scope_json, this_computer_only) \
             VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, 1, ?8, ?9, 1, ?10, ?11)",
            params![name, scope.kind(), incarnation, host, prefix, location, origin, store.key.key_id().to_hex(), sealed, scope_json, marked],
        )?;
        Ok(())
    });
}

fn put_sudo_password(store: &EncryptedStore, name: &str, computer: Option<&str>) {
    put_secret(
        store,
        name,
        &SecretScope::LocalProgram {
            program: LocalProgram::Sudo,
            r#use: LocalProgramUse::SudoPassword,
            targets: vec![LocalProgramTarget::Sudo {
                user: "root".to_owned(),
            }],
        },
        &SecretMaterial::LocalProgram(Secret::new("fixture-password".to_owned())),
        true,
    );
    if let Some(computer) = computer {
        store
            .fenced_write(|tx| {
                let incarnation: String = tx.query_row(
                    "SELECT incarnation FROM agent_secrets WHERE name = ?1",
                    [name],
                    |row| row.get(0),
                )?;
                local_programs::bind_row_tx(tx, &incarnation, computer)
            })
            .unwrap();
    }
}

fn context(modules: &[(&str, &[&str])]) -> RestoreRunContext {
    RestoreRunContext::new(
        RestoreRunId::new("restore-unit-run").unwrap(),
        RestorePlanDigest::from_hex(&"ab".repeat(32)).unwrap(),
        RestoreDocumentDigest::from_hex(&"cd".repeat(32)).unwrap(),
        Some(RestoreMachineId::new("old").unwrap()),
        RestoreMachineId::new("new").unwrap(),
        RestoreModulePrefixes::new(
            modules
                .iter()
                .map(|(id, prefixes)| {
                    (
                        (*id).to_owned(),
                        prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
                    )
                })
                .collect(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn outcome<T>(preparation: RestoreItemPreparation<T>) -> (RestoreOutcome, Option<RestoreReason>) {
    match preparation {
        RestoreItemPreparation::Ready(_) => (RestoreOutcome::Restored, None),
        RestoreItemPreparation::AlreadyHere => (RestoreOutcome::AlreadyHere, None),
        RestoreItemPreparation::Skipped(reason) => (RestoreOutcome::Skipped, Some(reason)),
    }
}

const BACKUP_COMPUTER: &str = "11111111111111111111111111111111";
const OTHER_COMPUTER: &str = "22222222222222222222222222222222";

fn same_computer_sudo_restore(
    source: &EncryptedStore,
    dest: &EncryptedStore,
) -> (RestoreOutcome, Option<RestoreReason>) {
    snapshot(source, |source| {
        let local = RestoreLocalPrograms::read(source, Some(BACKUP_COMPUTER)).unwrap();
        match reread_restore_saved_secret(source, &local, "sudo-password").unwrap() {
            RestoreItemRow::Decided {
                outcome, reason, ..
            } => (outcome, Some(reason)),
            RestoreItemRow::Candidate(candidate) => sql(dest, |conn| {
                let names = RestoreNames::read(conn, &dest.key).unwrap();
                Ok(outcome(candidate.prepare(dest, &names).unwrap()))
            }),
        }
    })
}

#[test]
fn same_computer_restore_rejects_a_sudo_password_owned_by_another_computer_in_the_backup() {
    let (_source_root, source) = rig("restore-sudo-foreign-owner", 211);
    let (_dest_root, dest) = rig("restore-sudo-foreign-owner-dest", 212);
    setting(&dest, OWN_COMPUTER, BACKUP_COMPUTER);
    setting(&dest, LOCAL_PROGRAMS_SETTING, "true");
    put_sudo_password(&source, "sudo-password", Some(OTHER_COMPUTER));

    assert_eq!(
        same_computer_sudo_restore(&source, &dest),
        (RestoreOutcome::Skipped, Some(RestoreReason::NotPortable)),
        "having a recorded owner is not enough to restore another computer's sudo password here"
    );
}

#[test]
fn same_computer_restore_does_not_rebind_a_sudo_password_to_another_vault_computer() {
    let (_source_root, source) = rig("restore-sudo-own-computer", 211);
    let (_dest_root, dest) = rig("restore-sudo-own-computer-dest", 212);
    put_sudo_password(&source, "sudo-password", Some(BACKUP_COMPUTER));
    setting(&dest, LOCAL_PROGRAMS_SETTING, "true");
    setting(&dest, OWN_COMPUTER, BACKUP_COMPUTER);
    assert_eq!(
        same_computer_sudo_restore(&source, &dest),
        (RestoreOutcome::Restored, None)
    );

    setting(&dest, OWN_COMPUTER, OTHER_COMPUTER);
    assert_eq!(
        same_computer_sudo_restore(&source, &dest),
        (RestoreOutcome::Skipped, Some(RestoreReason::NotAcceptedHere)),
        "a same-computer backup cannot give a sudo password to a vault belonging to another computer"
    );
}

#[test]
fn same_computer_restore_skips_a_sudo_password_when_the_person_disabled_local_programs() {
    let (_source_root, source) = rig("restore-sudo-local-programs", 211);
    let (_dest_root, dest) = rig("restore-sudo-local-programs-dest", 212);
    put_sudo_password(&source, "sudo-password", Some(BACKUP_COMPUTER));
    setting(&dest, OWN_COMPUTER, BACKUP_COMPUTER);
    setting(&dest, LOCAL_PROGRAMS_SETTING, "true");
    assert_eq!(
        same_computer_sudo_restore(&source, &dest),
        (RestoreOutcome::Restored, None)
    );

    setting(&dest, LOCAL_PROGRAMS_SETTING, "false");
    assert_eq!(
        same_computer_sudo_restore(&source, &dest),
        (
            RestoreOutcome::Skipped,
            Some(RestoreReason::NotAcceptedHere)
        ),
        "restoring a sudo password must honor the person's local-programs switch"
    );
}

#[test]
fn saved_secret_scopes_material_and_mark_are_prepared_on_single_and_home() {
    let (_source_root, source) = rig("restore-saved-source", 211);
    let (_dest_root, destination) = rig("restore-saved-dest", 212);
    let cases = [
        (
            "api",
            key_scope("authorization_bearer"),
            api_material(),
            true,
        ),
        ("api-rules", multi_host(), api_material(), false),
        (
            "login",
            SecretScope::SiteLogin {
                origin: origin("restore.example"),
            },
            site_material(),
            false,
        ),
        (
            "login-origins",
            SecretScope::SiteLoginOrigins {
                origins: [origin("other.example"), origin("restore.example")].into(),
            },
            site_material(),
            true,
        ),
    ];
    for (name, scope, material, marked) in &cases {
        put_secret(&source, name, scope, material, *marked);
    }
    setting(&destination, MULTI_HOST_SETTING, "true");
    for home in [false, true] {
        if home {
            setting(&destination, SECRET_HOME_SETTING, SECRET_HOME_SELF);
            assert!(matches!(
                destination.secret_home_role(),
                SecretHomeRole::Home { .. }
            ));
        } else {
            assert_eq!(destination.secret_home_role(), SecretHomeRole::Single);
        }
        snapshot(&source, |source| {
            sql(&destination, |conn| {
                let names = RestoreNames::read(conn, &destination.key).unwrap();
                let mut seen = 0;
                visit_restore_saved_secrets::<RestoreItemReadError>(
                    source,
                    &RestoreLocalPrograms::default(),
                    |position, row| {
                        seen += 1;
                        let (name, scope, material, marked) = &cases[seen - 1];
                        assert_eq!(position, seen as u64);
                        let RestoreItemRow::Candidate(candidate) = row else {
                            panic!("expected a candidate")
                        };
                        assert_eq!(candidate.name, *name);
                        let RestoreItemPreparation::Ready(prepared) =
                            candidate.prepare(&destination, &names)?
                        else {
                            panic!("expected a prepared secret")
                        };
                        assert_eq!(prepared.name, *name);
                        assert!(prepared.scope == *scope);
                        assert!(prepared.material == *material);
                        assert_eq!(prepared.this_computer_only, *marked);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(seen, cases.len());
                assert_eq!(
                    conn.query_row("SELECT count(*) FROM agent_secrets", [], |row| row
                        .get::<_, i64>(0))?,
                    0
                );
                Ok(())
            })
        });
    }
}

#[test]
fn remote_roles_do_not_hide_excluded_damaged_or_taken_saved_secrets() {
    use RestoreOutcome::*;
    use RestoreReason::*;

    let (_source_root, source) = rig("restore-saved-remote-source", 213);
    let (_dest_root, destination) = rig("restore-saved-remote-dest", 214);
    let (_incomplete_root, incomplete) = rig("restore-saved-incomplete", 215);
    let scope = key_scope("authorization_bearer");
    put_module_item(&source, "slack", "slack.token", b"fixture-item", false);
    for name in ["b-bad-scope", "c-bad-envelope", "d-taken", "e-free"] {
        put_secret(&source, name, &scope, &api_material(), false);
    }
    put_sudo_password(&source, "a-machine", None);
    sql(&source, |conn| {
        conn.execute(
            "UPDATE agent_secrets SET host = '' WHERE name = 'b-bad-scope'",
            [],
        )?;
        conn.execute(
            "UPDATE agent_secrets SET envelope = x'' WHERE name IN ('a-machine', 'c-bad-envelope')",
            [],
        )?;
        Ok(())
    });
    for (dest, self_member) in [
        (
            &destination,
            Some("fed-computer:22222222222222222222222222222222"),
        ),
        (&incomplete, None),
    ] {
        put_secret(dest, "d-taken", &scope, &api_material(), true);
        setting(
            dest,
            SECRET_HOME_SETTING,
            "fed-computer:11111111111111111111111111111111",
        );
        if let Some(member) = self_member {
            setting(dest, SELF_MEMBER_SETTING, member);
        }
        let role = dest.secret_home_role();
        assert_eq!(
            role.as_str(),
            if self_member.is_some() {
                "remote"
            } else {
                "remote_setup_incomplete"
            }
        );
        snapshot(&source, |source| {
            sql(dest, |conn| {
                let names = RestoreNames::read(conn, &dest.key).unwrap();
                let mut decisions = Vec::new();
                visit_restore_saved_secrets::<RestoreItemReadError>(
                    source,
                    &RestoreLocalPrograms::default(),
                    |position, row| {
                        let (status, reason) = match row {
                            RestoreItemRow::Decided {
                                outcome,
                                reason,
                                owner,
                            } => {
                                assert!(owner.is_none());
                                (outcome, Some(reason))
                            }
                            RestoreItemRow::Candidate(candidate) => {
                                outcome(candidate.prepare(dest, &names)?)
                            }
                        };
                        decisions.push((position, status, reason));
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(
                    decisions,
                    [
                        (1, Skipped, Some(NotPortable)),
                        (2, Damaged, Some(Unreadable)),
                        (3, Damaged, Some(Unreadable)),
                        (4, AlreadyHere, None),
                        (5, Skipped, Some(SecretsHomeElsewhere)),
                    ]
                );
                let ctx = context(&[("slack", &["slack."])]);
                let mut seen_module = false;
                visit_restore_module_items::<RestoreItemReadError>(source, &ctx, |_, row| {
                    let RestoreItemRow::Candidate(candidate) = row else {
                        panic!("expected a module candidate")
                    };
                    assert_eq!(
                        outcome(candidate.prepare(&names, &mut RestoreModulePlaces::default())?),
                        (Restored, None)
                    );
                    seen_module = true;
                    Ok(())
                })
                .unwrap();
                assert!(seen_module);
                Ok(())
            })
        });
        assert_eq!(dest.secret_home_role(), role);
    }
    assert_eq!(
        sql(&source, |conn| conn.query_row(
            "SELECT count(*) FROM agent_secrets WHERE state = 'active'",
            [],
            |row| row.get::<_, i64>(0)
        )),
        5
    );
}

#[test]
fn saved_secret_settings_fail_closed_on_the_destination_snapshot() {
    use RestoreItemReadError::Storage;
    use RestoreOutcome::*;
    use RestoreReason::*;

    let (_source_root, source) = rig("restore-settings-source", 216);
    let (_dest_root, dest) = rig("restore-settings-dest", 217);
    put_secret(&source, "extended", &multi_host(), &api_material(), false);
    let legacy_scope = SecretScope::ApiKeyRules {
        rules: vec![SecretRule {
            host: "*.github.io".to_owned(),
            path_prefix: None,
            port: None,
        }],
        location: "authorization_bearer".to_owned(),
    };
    put_secret(
        &source,
        "legacy-wildcard",
        &legacy_scope,
        &api_material(),
        false,
    );
    put_secret(
        &source,
        "flat",
        &key_scope("authorization_bearer"),
        &api_material(),
        false,
    );
    put_secret(
        &source,
        "basic",
        &key_scope("authorization_basic:user"),
        &api_material(),
        false,
    );
    snapshot(&source, |source| {
        sql(&dest, |conn| {
            // The settings change on this connection only. A second connection or the
            // ordinary fail-soft reader would not see these as storage failures.
            let tx = conn.unchecked_transaction()?;
            let names = RestoreNames::read(&tx, &dest.key).unwrap();
            let classify = |name| {
                let RestoreItemRow::Candidate(candidate) =
                    reread_restore_saved_secret(source, &RestoreLocalPrograms::default(), name)
                        .unwrap()
                else {
                    panic!("expected a candidate")
                };
                candidate.prepare(&dest, &names).map(outcome)
            };
            assert_eq!(classify("extended"), Ok((Skipped, Some(NotAcceptedHere))));
            assert_eq!(classify("flat"), Ok((Restored, None)));
            assert_eq!(classify("basic"), Ok((Skipped, Some(NotAcceptedHere))));
            for (gate, name) in [
                (MULTI_HOST_SETTING, "extended"),
                (BASIC_AUTH_SETTING, "basic"),
            ] {
                tx.execute(
                    "INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES (?1, x'00', 1)",
                    [gate],
                )?;
                assert_eq!(classify(name), Err(Storage));
                assert_eq!(classify("flat"), Ok((Restored, None)));
                tx.execute("UPDATE settings SET value = 'true' WHERE name = ?1", [gate])?;
                assert_eq!(classify(name), Ok((Restored, None)));
            }
            assert_eq!(
                classify("legacy-wildcard"),
                Ok((Skipped, Some(NotAcceptedHere)))
            );
            tx.execute(
                "INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES (?1, 'invalid', 1)",
                [SECRET_HOME_SETTING],
            )?;
            assert_eq!(classify("flat"), Err(Storage));
            assert!(matches!(
                reread_restore_saved_secret(source, &RestoreLocalPrograms::default(), "missing"),
                Err(Storage)
            ));
            Ok(())
        })
    });
    assert_eq!(dest.secret_home_role(), SecretHomeRole::Single);
}

fn put_module_item(store: &EncryptedStore, owner: &str, name: &str, value: &[u8], protected: bool) {
    let id = format!("module-secret|{owner}|{name}");
    let sealed = crate::envelope::seal(
        &store.key,
        value,
        &crate::RecordBinding {
            credential_id: &id,
            record_version: 7,
        },
    )
    .unwrap();
    sql(store, |conn| {
        conn.execute(
            "INSERT INTO module_secrets (module_id, name, version, protected, state, key_id, envelope, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, 7, ?3, 'active', ?4, ?5, 1, 1)",
            params![owner, name, protected, store.key.key_id().to_hex(), sealed],
        )?;
        Ok(())
    });
}

#[test]
fn module_prefixes_are_exact_and_reserved_owners_win_even_with_matching_prefixes() {
    use RestoreOutcome::*;
    use RestoreReason::*;

    let (_source_root, source) = rig("restore-module-scope-source", 218);
    let (_dest_root, destination) = rig("restore-module-scope-dest", 219);
    let callosum_cases = [
        "device-token",
        "enroll-transition",
        "identity",
        "pending-enrollment",
        "push-seal.17",
        "push-seal.current",
    ];
    for name in callosum_cases {
        put_module_item(&source, "callosum", name, b"fixture-item", false);
    }
    put_module_item(&source, "engram", "backup.token", b"fixture-item", false);
    put_module_item(&source, "slack", "SLACK.token", b"fixture-item", false);
    put_module_item(&source, "slack", "slack.TOKEN", b"fixture-item", false);
    put_module_item(&source, "slack", "slack.damaged", b"fixture-item", false);
    put_module_item(
        &source,
        "slack",
        "slack.oversize",
        &vec![b'x'; 65_537],
        false,
    );
    put_module_item(&source, "slack", "slack.protected", b"fixture-item", true);
    let max_value = vec![b'x'; 65_536];
    put_module_item(&source, "slack", "slack.token", &max_value, false);
    put_module_item(&source, "slackbot", "slack.token", b"fixture-item", false);
    sql(&source, |conn| {
        conn.execute("UPDATE module_secrets SET envelope = x'' WHERE module_id = 'slack' AND name = 'slack.damaged'", [])?;
        Ok(())
    });
    let restricted = context(&[("slack", &["slack."])]);
    // The undelimited identity name can be matched by no manifest prefix. A
    // neighboring legacy item exercises the same blanket owner rule with a match.
    put_module_item(
        &source,
        "callosum",
        "identity.current",
        b"fixture-item",
        false,
    );
    let permitting_reserved = context(&[
        ("slack", &["slack."]),
        (
            "callosum",
            &["device-", "enroll-", "identity.", "pending-", "push-seal."],
        ),
        ("engram", &["backup."]),
    ]);
    let empty = context(&[]);
    snapshot(&source, |source| {
        sql(&destination, |conn| {
            let names = RestoreNames::read(conn, &destination.key).unwrap();
            for (ctx, admit_slack) in [
                (&restricted, true),
                (&permitting_reserved, true),
                (&empty, false),
            ] {
                let mut observed = Vec::new();
                let mut places = RestoreModulePlaces::default();
                visit_restore_module_items::<RestoreItemReadError>(source, ctx, |position, row| {
                    assert_eq!(position, observed.len() as u64 + 1);
                    let decision = match row {
                        RestoreItemRow::Decided {
                            outcome,
                            reason,
                            owner,
                        } => {
                            if reason == Unreadable {
                                assert_eq!(
                                    owner.as_ref().map(ModuleSecretOwner::as_str),
                                    Some("slack")
                                );
                            } else {
                                assert!(owner.is_none());
                            }
                            (outcome, Some(reason))
                        }
                        RestoreItemRow::Candidate(candidate) => {
                            match candidate.prepare(&names, &mut places)? {
                                RestoreItemPreparation::Ready(item) => {
                                    assert_eq!(item.owner.as_str(), "slack");
                                    assert_eq!(item.name, "slack.token");
                                    assert!(item.value.as_slice() == max_value.as_slice());
                                    (Restored, None)
                                }
                                preparation => outcome(preparation),
                            }
                        }
                    };
                    observed.push(decision);
                    Ok(())
                })
                .unwrap();
                let not_portable = (Skipped, Some(NotPortable));
                let not_allowed = (Skipped, Some(ModuleNameNotAllowed));
                let invalid = (Skipped, Some(NotAcceptedHere));
                assert_eq!(observed[..8], [not_portable; 8]);
                assert_eq!(
                    observed[8..],
                    if admit_slack {
                        [
                            not_allowed,
                            invalid,
                            (Damaged, Some(Unreadable)),
                            invalid,
                            not_portable,
                            (Restored, None),
                            not_allowed,
                        ]
                    } else {
                        [
                            not_allowed,
                            not_allowed,
                            not_allowed,
                            not_allowed,
                            not_portable,
                            not_allowed,
                            not_allowed,
                        ]
                    }
                );
            }
            Ok(())
        })
    });
    assert_eq!(
        sql(&source, |conn| conn.query_row(
            "SELECT state FROM module_secrets WHERE module_id = 'slack' AND name = 'slack.damaged'",
            [],
            |row| row.get::<_, String>(0)
        )),
        "active"
    );
}

#[test]
fn module_capacity_reserves_in_byte_order_and_is_read_again_on_the_next_pass() {
    use crate::{
        record::{CredentialKind, VaultRecord},
        store::restore_keys::{visit_restore_keys, RestoreKeyRow},
    };
    use RestoreOutcome::*;
    use RestoreReason::*;

    let (_source_root, source) = rig("restore-module-capacity-source", 220);
    let (_dest_root, destination) = rig("restore-module-capacity-dest", 221);
    for name in ["slack.b", "slack.a", "slack.z", "slack.A"] {
        put_module_item(&source, "slack", name, b"fixture-item", false);
    }
    source
        .create(
            "opaque:fixture-key",
            &VaultRecord::new_static(
                CredentialKind::Opaque,
                "fixture",
                b"fixture-material".to_vec(),
                None,
            ),
        )
        .unwrap();
    let slack = ModuleSecretOwner::new("slack").unwrap();
    put_module_item(&destination, "slack", "slack.z", b"destination-value", true);
    sql(&destination, |conn| {
        conn.execute(
            "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 62) \
             INSERT INTO module_secrets (module_id, name, version, protected, state, key_id, envelope, created_at_ms, updated_at_ms) \
             SELECT 'slack', 'existing-' || n, 1, 0, 'corrupt', ?1, x'', 1, 1 FROM seq",
            [destination.key.key_id().to_hex()],
        )?;
        Ok(())
    });
    let ctx = context(&[("slack", &["slack."])]);
    snapshot(&source, |source| {
        let pass = || {
            sql(&destination, |conn| {
                let names = RestoreNames::read(conn, &destination.key).unwrap();
                let mut places = RestoreModulePlaces::default();
                let mut decisions = Vec::new();
                visit_restore_module_items::<RestoreItemReadError>(
                    source,
                    &ctx,
                    |position, row| {
                        let RestoreItemRow::Candidate(candidate) = row else {
                            panic!("expected a candidate")
                        };
                        let name = candidate.name.to_owned();
                        assert_eq!(candidate.owner.as_str(), "slack");
                        decisions.push((
                            position,
                            name,
                            outcome(candidate.prepare(&names, &mut places)?),
                        ));
                        Ok(())
                    },
                )
                .unwrap();

                let mut key_count = 0;
                visit_restore_keys::<RestoreItemReadError>(source, |_, row| {
                    let RestoreKeyRow::Candidate(candidate) = row else {
                        panic!("expected an unrelated key")
                    };
                    assert_eq!(
                        names
                            .key_taken_outcome(&candidate, &destination.key)
                            .unwrap(),
                        None
                    );
                    assert!(candidate.prepare().is_ok());
                    key_count += 1;
                    Ok(())
                })
                .unwrap();
                assert_eq!(key_count, 1);
                Ok(decisions)
            })
        };
        let summarize = |rows: Vec<(_, String, _)>| {
            rows.into_iter()
                .map(|(pos, _, decision)| (pos, decision))
                .collect::<Vec<_>>()
        };
        let check = pass();
        assert_eq!(
            check
                .iter()
                .map(|(_, name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["slack.A", "slack.a", "slack.b", "slack.z"]
        );
        assert_eq!(
            summarize(check),
            [
                (1, (Skipped, Some(NotAcceptedHere))),
                (2, (Restored, None)),
                (3, (Skipped, Some(ModuleFull))),
                (4, (AlreadyHere, None)),
            ]
        );
        destination
            .put_module_secret(&slack, "slack.a", b"new-destination-value", None, None)
            .unwrap();
        assert_eq!(
            summarize(pass()),
            [
                (1, (Skipped, Some(NotAcceptedHere))),
                (2, (AlreadyHere, None)),
                (3, (Skipped, Some(ModuleFull))),
                (4, (AlreadyHere, None)),
            ]
        );
        let RestoreItemRow::Candidate(reread) =
            reread_restore_module_item(source, &ctx, &slack, "slack.b").unwrap()
        else {
            panic!("expected a candidate")
        };
        assert_eq!(reread.name, "slack.b");
        assert!(matches!(
            reread_restore_module_item(source, &ctx, &slack, "slack.missing"),
            Err(RestoreItemReadError::Storage)
        ));
    });
    assert!(
        destination
            .get_module_secret(&slack, "slack.a")
            .unwrap()
            .value
            .expose()
            == b"new-destination-value"
    );
}
