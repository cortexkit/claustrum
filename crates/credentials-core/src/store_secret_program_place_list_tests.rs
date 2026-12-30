use super::*;
use crate::program_place_reading::{ProgramReadError, ProgramReading, ProgramRefusal};
use crate::store::FleetPageInputs;
use crate::test_support::absolute_program_test_path;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::{oneshot, Mutex};

// Only one list refresh can run in a process, even on different test stores.
static LIST_REFRESH_TEST: Mutex<()> = Mutex::const_new(());

fn list(store: &EncryptedStore, machine: Option<&str>) -> Value {
    store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine,
                ..Default::default()
            },
            || NOW,
        )
        .unwrap()
}

#[test]
fn program_place_list_sample_contains_all_states_and_only_this_computers_places() {
    use crate::program_place_reading::ProgramFileIdentity;
    use crate::test_support::secret_page::agent_secret;

    let (_root, store) = rig("program-place-list-sample", 51);
    let website = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let web = "00000000000000000000000000000001";
    let only = "00000000000000000000000000000002";
    agent_secret(&store, "web", web, &website);
    agent_secret(&store, "only", only, &SecretScope::ProgramsOnly);
    agent_secret(
        &store,
        "empty",
        "00000000000000000000000000000003",
        &website,
    );
    agent_secret(
        &store,
        "login",
        "00000000000000000000000000000004",
        &SecretScope::SiteLogin {
            origin: "https://x.test".into(),
        },
    );
    let web_owner = owner("web", web);
    let only_owner = owner("only", only);
    let confirmed = file(absolute_program_test_path("/opt/sample/backup-a"));
    let mut ids = Vec::new();
    for (owner, chosen, resolved, refusal) in [
        (
            web_owner,
            "/opt/sample/working",
            "/opt/sample/backup-a",
            None,
        ),
        (web_owner, "/opt/sample/moved", "/opt/sample/backup-b", None),
        (
            only_owner,
            "/opt/sample/gone",
            "/opt/sample/backup-a",
            Some(ProgramRefusal::Missing),
        ),
        (
            only_owner,
            "/opt/sample/refused",
            "/opt/sample/backup-a",
            Some(ProgramRefusal::PathUnsafe),
        ),
    ] {
        let place = store
            .add_secret_program_place(owner, &absolute_program_test_path(chosen), &confirmed, NOW)
            .unwrap()
            .place;
        let ticket = store
            .begin_secret_program_reading(owner, &place.place_id)
            .unwrap();
        let observed = match refusal {
            Some(reason) => ProgramReading::refused(reason),
            None => ProgramReading {
                file: Some(absolute_program_test_path(resolved)),
                identity: Some(ProgramFileIdentity {
                    device: 1,
                    inode: 2,
                    size: 37,
                    ctime: 3,
                    ctime_nsec: 4,
                }),
                sha256: Some(confirmed.sha256.clone()),
                rule_version: secret_rules::program_place::RULE_VERSION,
                refusal: None,
            },
        };
        assert!(store
            .complete_secret_program_reading(ticket, &observed)
            .unwrap());
        ids.push(place.place_id);
    }
    store
        .add_secret_program_place(
            SecretProgramPlaceOwner {
                machine_id: Some(AWAY),
                ..web_owner
            },
            &absolute_program_test_path("/opt/sample/away"),
            &confirmed,
            NOW,
        )
        .unwrap();
    for row in list(&store, None)["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["kind"] == "agent_api_key")
    {
        assert_eq!(row["programs"], json!([]));
    }
    let mut result = list(&store, Some(HERE));
    for rows in ["secrets", "program_secrets"] {
        for row in result[rows].as_array_mut().unwrap() {
            if let Some(places) = row.get_mut("programs").and_then(Value::as_array_mut) {
                for place in &mut *places {
                    let id = place["place_id"].as_str().unwrap();
                    let index = ids.iter().position(|actual| actual == id).unwrap();
                    place["place_id"] = json!(format!("{:032x}", index + 1));
                    #[cfg(windows)]
                    {
                        // Check the native paths, then drop the drive for the published sample.
                        let sample_path = |value: &mut Value| {
                            *value = json!(value.as_str().unwrap().strip_prefix("C:").unwrap());
                        };
                        sample_path(&mut place["path"]);
                        sample_path(&mut place["file"]);
                        if let Some(found) = place.get_mut("found") {
                            sample_path(&mut found["file"]);
                        }
                    }
                }
                places.sort_by(|a, b| a["place_id"].as_str().cmp(&b["place_id"].as_str()));
            }
        }
    }
    let sample = json!({"request":{"method":"secret.list","params":{}}, "reply":{"result":result}});
    let sample = serde_json::to_string_pretty(&sample).unwrap() + "\n";
    let path = "tests/fixtures/program-place-list-v1.json";
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(Path::new(env!("CARGO_MANIFEST_DIR")).join(path), sample).unwrap();
    } else {
        assert_eq!(
            sample,
            include_str!("../tests/fixtures/program-place-list-v1.json")
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_place_lists_show_the_cache_during_refresh_and_can_refresh_again() {
    use crate::program_place_reading::check_program_path;
    use std::{fs, os::unix::fs::PermissionsExt};

    let _serial = LIST_REFRESH_TEST.lock().await;
    let (root, store) = rig("program-place-list-refresh", 51);
    let store = Arc::new(store);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let path = fs::canonicalize(&*root).unwrap().join("backup");
    fs::write(&path, b"#!/usr/bin/sample\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let path = path.to_str().unwrap();
    let mut observed = check_program_path(path).await.unwrap();
    assert_eq!(
        observed.refusal(),
        Some(ProgramRefusal::Rule(
            secret_rules::program_place::Refused::Script
        ))
    );
    observed.refusal = None;
    observed.rule_version = 0;
    let confirmed = reading::as_file(&observed).unwrap();
    let place = store
        .add_secret_program_place(owner, path, &confirmed, NOW)
        .unwrap()
        .place;
    let seed = store
        .begin_secret_program_reading(owner, &place.place_id)
        .unwrap();
    assert!(store
        .complete_secret_program_reading(seed, &observed)
        .unwrap());

    let writes = store.subscribe_writes();
    let initial = list(&store, Some(HERE));
    let (started, wait_for_start) = oneshot::channel();
    let (release, stay_held) = oneshot::channel();
    let signals = std::sync::Mutex::new(Some((started, stay_held)));
    let refresh = store
        .start_listed_program_refresh(Some(HERE), &initial, move |ticket| {
            let (started, stay_held) = signals.lock().unwrap().take().unwrap();
            async move {
                let observed = ticket.read_for_list().await;
                started.send(()).unwrap();
                stay_held.await.unwrap();
                (ticket, observed)
            }
        })
        .unwrap();
    wait_for_start.await.unwrap();
    let during = list(&store, Some(HERE));
    assert_eq!(during, initial);
    assert_eq!(during["secrets"][0]["programs"][0]["state"], "ok");
    assert!(store
        .start_listed_program_refresh(Some(HERE), &during, |_| async {
            panic!("a list while a refresh is held must not enqueue another worker")
        })
        .is_none());
    release.send(()).unwrap();
    refresh.await.unwrap();
    let after = list(&store, Some(HERE));
    let row = &after["secrets"][0]["programs"][0];
    assert_eq!(row["state"], "refused");
    assert_eq!(row["reason"], "script");
    assert_eq!(row["sha256"], confirmed.sha256);
    assert!(row.get("found").is_none());

    fs::remove_file(path).unwrap();
    store
        .start_listed_program_refresh(Some(HERE), &after, |ticket| async move {
            let observed = ticket.read_for_list().await;
            (ticket, observed)
        })
        .expect("a completed refresh must make room for the next list")
        .await
        .unwrap();
    assert_eq!(
        list(&store, Some(HERE))["secrets"][0]["programs"][0]["state"],
        "missing"
    );
    assert!(
        !writes.has_changed().unwrap(),
        "list readings must not publish events"
    );
}

fn add_listed_place(store: &EncryptedStore, owner: SecretProgramPlaceOwner<'_>) {
    let confirmed = file(absolute_program_test_path(&format!(
        "/opt/sample/{}",
        owner.name
    )));
    store
        .add_secret_program_place(owner, &confirmed.file, &confirmed, NOW)
        .unwrap();
}

fn missing() -> ProgramReading {
    ProgramReading::refused(ProgramRefusal::Missing)
}

#[tokio::test]
async fn a_list_reading_does_not_keep_the_old_vault_open() {
    let _serial = LIST_REFRESH_TEST.lock().await;
    let (root, store) = rig("program-list-vault-lifetime", 51);
    let store = Arc::new(store);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    add_listed_place(&store, owner("sample", &incarnation));

    let (started, reading) = oneshot::channel();
    let (finish, held) = oneshot::channel();
    let signals = std::sync::Mutex::new(Some((started, held)));
    let worker = store
        .start_listed_program_refresh(Some(HERE), &list(&store, Some(HERE)), move |ticket| {
            let (started, held) = signals.lock().unwrap().take().unwrap();
            async move {
                started.send(()).unwrap();
                held.await.unwrap();
                (ticket, Ok(missing()))
            }
        })
        .unwrap();
    reading.await.unwrap();
    let old_vault = Arc::downgrade(&store);
    drop(store);
    let reopened = old_vault.upgrade().is_none().then(|| reopen(&root, 51));
    finish.send(()).unwrap();
    worker.await.unwrap();
    let reopened = reopened.expect("a pending file read kept the old vault alive");
    assert_eq!(
        list(&reopened, Some(HERE))["secrets"][0]["programs"][0]["state"],
        "ok"
    );
}

#[tokio::test]
async fn deleted_and_replaced_keys_do_not_stop_the_rest_of_a_list_refresh() {
    let _serial = LIST_REFRESH_TEST.lock().await;
    let (_root, store) = rig("program-list-retired-keys", 51);
    let store = Arc::new(store);
    for name in ["deleted", "replaced", "survivor"] {
        let incarnation = put(&store, &api_key(name, "authorization_bearer"));
        add_listed_place(&store, owner(name, &incarnation));
    }
    let initial = list(&store, Some(HERE));
    assert_eq!(initial["secrets"][0]["name"], "deleted");
    assert_eq!(initial["secrets"][1]["name"], "replaced");
    assert_eq!(initial["secrets"][2]["name"], "survivor");
    for name in ["deleted", "replaced"] {
        store
            .secret_operator_delete_audited(name, "operator")
            .unwrap();
    }
    let current = put(&store, &api_key("replaced", "authorization_bearer"));
    assert_ne!(initial["secrets"][1]["incarnation"], current);

    store
        .start_listed_program_refresh(Some(HERE), &initial, |ticket| async move {
            assert!(ticket.place().path.ends_with("/survivor"));
            (ticket, Ok(missing()))
        })
        .unwrap()
        .await
        .unwrap();
    let after = list(&store, Some(HERE));
    assert_eq!(after["secrets"][0]["programs"], json!([]));
    assert_eq!(after["secrets"][1]["name"], "survivor");
    assert_eq!(after["secrets"][1]["programs"][0]["state"], "missing");
}

#[tokio::test]
async fn a_list_refresh_skips_files_it_cannot_read_consistently() {
    let _serial = LIST_REFRESH_TEST.lock().await;
    let (_root, store) = rig("program-list-unstable-files", 51);
    let store = Arc::new(store);
    for name in ["changing", "invalid", "stable"] {
        let incarnation = put(&store, &api_key(name, "authorization_bearer"));
        add_listed_place(&store, owner(name, &incarnation));
    }
    let initial = list(&store, Some(HERE));
    assert_eq!(initial["secrets"][0]["name"], "changing");
    assert_eq!(initial["secrets"][1]["name"], "invalid");
    assert_eq!(initial["secrets"][2]["name"], "stable");
    store
        .start_listed_program_refresh(Some(HERE), &initial, |ticket| async move {
            let result = if ticket.place().path.ends_with("/changing") {
                Err(ProgramReadError::ChangedDuringRead)
            } else if ticket.place().path.ends_with("/invalid") {
                Err(ProgramReadError::InvalidPath)
            } else {
                Ok(missing())
            };
            (ticket, result)
        })
        .unwrap()
        .await
        .unwrap();
    let after = list(&store, Some(HERE));
    assert_eq!(
        after["secrets"][0]["programs"],
        initial["secrets"][0]["programs"]
    );
    assert_eq!(
        after["secrets"][1]["programs"],
        initial["secrets"][1]["programs"]
    );
    assert_eq!(after["secrets"][2]["programs"][0]["state"], "missing");
}

#[tokio::test]
async fn a_list_refresh_stops_when_the_reader_is_unavailable() {
    let _serial = LIST_REFRESH_TEST.lock().await;
    let (_root, store) = rig("program-list-reader-unavailable", 51);
    let store = Arc::new(store);
    for name in ["first", "second"] {
        let incarnation = put(&store, &api_key(name, "authorization_bearer"));
        add_listed_place(&store, owner(name, &incarnation));
    }
    let initial = list(&store, Some(HERE));
    assert_eq!(initial["secrets"][0]["name"], "first");
    assert_eq!(initial["secrets"][1]["name"], "second");
    for error in [
        ProgramReadError::Busy,
        ProgramReadError::UnsupportedPlatform,
    ] {
        store
            .start_listed_program_refresh(Some(HERE), &initial, move |ticket| async move {
                let result = if ticket.place().path.ends_with("/first") {
                    Err(error)
                } else {
                    Ok(missing())
                };
                (ticket, result)
            })
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            list(&store, Some(HERE)),
            initial,
            "reader returned {error:?}"
        );
    }
}

#[tokio::test]
async fn program_only_keys_refresh_even_when_the_website_list_is_empty() {
    let _serial = LIST_REFRESH_TEST.lock().await;
    let (_root, store) = rig("program-list-program-only", 51);
    let store = Arc::new(store);
    let incarnation = "00000000000000000000000000000001";
    crate::test_support::secret_page::agent_secret(
        &store,
        "backup",
        incarnation,
        &SecretScope::ProgramsOnly,
    );
    add_listed_place(&store, owner("backup", incarnation));
    let initial = list(&store, Some(HERE));
    assert_eq!(initial["secrets"], json!([]));
    assert_eq!(initial["program_secrets"][0]["programs"][0]["state"], "ok");
    store
        .start_listed_program_refresh(Some(HERE), &initial, |ticket| async move {
            (ticket, Ok(missing()))
        })
        .expect("a listed program-only key needs a reading")
        .await
        .unwrap();
    assert_eq!(
        list(&store, Some(HERE))["program_secrets"][0]["programs"][0]["state"],
        "missing"
    );
}
